//! Scripted HTTPS responses to the real CLI. Each poll must present the
//! original ticket, including when the server may already have redeemed it.
use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio_native_tls::{TlsAcceptor, native_tls};

enum Reply {
    Limited,
    Disconnect,
    Token,
    Denied,
    Malformed,
    WrongCertificate,
}

async fn run_polls(replies: &[Reply], expected_exit: i32) {
    let dir = temp_dir("issuer-retry");
    let session = dir.join("session");
    let ca = dir.join("cert.pem");
    write_private(&session, "previous");
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).expect("cert");
    let pem = cert.cert.pem();
    write_private(&ca, &pem);
    let identity = native_tls::Identity::from_pkcs8(
        pem.as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
    )
    .expect("key");
    let tls = TlsAcceptor::from(native_tls::TlsAcceptor::new(identity).expect("TLS"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let addr = listener.local_addr().expect("address");
    let id = "a".repeat(32);
    let secret = "b".repeat(64);
    let token = "c".repeat(64);
    let ticket = serde_json::json!({"code":"abcd1234","id":id,"secret":secret}).to_string();
    let poll = serde_json::json!({"id":id,"secret":secret}).to_string();
    let mut child = boopie(&["connect"], &[])
        .env("BOOPIE_ISSUER_URL", format!("https://{addr}"))
        .env("BOOPIE_ISSUER_CA_FILE", ca)
        .env("BOOPIE_SESSION_FILE", &session)
        .spawn()
        .expect("connect");
    let serve = async {
        for step in std::iter::once(None).chain(replies.iter().map(Some)) {
            let (stream, _) = listener.accept().await.expect("accept");
            if matches!(step, Some(Reply::WrongCertificate)) {
                let wrong =
                    rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).expect("cert");
                let key = native_tls::Identity::from_pkcs8(
                    wrong.cert.pem().as_bytes(),
                    wrong.signing_key.serialize_pem().as_bytes(),
                )
                .expect("key");
                let untrusted = TlsAcceptor::from(native_tls::TlsAcceptor::new(key).expect("TLS"));
                assert!(untrusted.accept(stream).await.is_err());
                continue;
            }
            let mut stream = BufReader::new(tls.accept(stream).await.expect("TLS handshake"));
            let mut line = String::new();
            stream.read_line(&mut line).await.expect("request");
            let (path, body) = if step.is_none() {
                ("/connect/start", "{}")
            } else {
                ("/connect/poll", poll.as_str())
            };
            assert_eq!(line, format!("POST {path} HTTP/1.1\r\n"));
            while line != "\r\n" {
                line.clear();
                assert!(stream.read_line(&mut line).await.expect("header") > 0);
            }
            let mut bytes = vec![0; body.len()];
            stream.read_exact(&mut bytes).await.expect("body");
            assert!(bytes == body.as_bytes());
            let (status, text) = match step {
                None => ("200 OK", ticket.as_str()),
                Some(Reply::Limited) => ("429 Too Many Requests", ""),
                Some(Reply::Disconnect) => {
                    stream
                        .shutdown()
                        .await
                        .expect("close without HTTP response");
                    continue;
                }
                Some(Reply::Token) => ("200 OK", token.as_str()),
                Some(Reply::Denied) => ("403 Forbidden", ""),
                Some(Reply::Malformed) => ("200 OK", "not a token"),
                Some(Reply::WrongCertificate) => unreachable!(),
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{text}",
                text.len()
            );
            stream.write_all(reply.as_bytes()).await.expect("response");
            stream.shutdown().await.expect("close");
        }
        // Detect an unexpected extra start or retry rather than waiting for
        // the five-minute command timeout if the client regresses.
        loop {
            if child.try_wait().expect("status").is_some() {
                break;
            }
            tokio::select! {
                _ = listener.accept() => panic!("unexpected additional request"),
                _ = tokio::time::sleep(Duration::from_millis(20)) => (),
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(18), serve)
        .await
        .is_err()
    {
        let _ = stop(child);
        panic!("connect did not complete the scripted exchange");
    }
    let out = child.wait_with_output().expect("output");
    assert_eq!(out.status.code(), Some(expected_exit));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("abcd1234") && !stderr.contains(&secret) && !stderr.contains(&token));
    let expected = if expected_exit == 0 {
        token.as_str()
    } else {
        "previous\n"
    };
    assert!(std::fs::read(&session).expect("session") == expected.as_bytes());
}

#[tokio::test]
async fn rate_limited_poll_reuses_ticket_and_saves_token() {
    run_polls(&[Reply::Limited, Reply::Token], 0).await;
}

#[tokio::test]
async fn interrupted_poll_reuses_ticket_and_saves_token() {
    run_polls(&[Reply::Disconnect, Reply::Token], 0).await;
}

#[tokio::test]
async fn invalid_poll_certificate_is_terminal() {
    run_polls(&[Reply::WrongCertificate], 1).await;
}

#[tokio::test]
async fn malformed_poll_reply_is_terminal() {
    run_polls(&[Reply::Malformed], 1).await;
}

#[tokio::test]
async fn lost_redemption_does_not_restart_or_replace_the_session_file() {
    run_polls(&[Reply::Disconnect, Reply::Denied], 5).await;
}
