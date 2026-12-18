use super::*;
use tokio::time::Instant;

#[tokio::test]
async fn cleanup_retries_rate_limit_with_the_same_token() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let client = Client {
        http: reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client"),
        origin: format!("http://{}", listener.local_addr().expect("addr")),
    };
    let token = "a".repeat(64);
    let serve = async {
        for status in ["429 Too Many Requests", "204 No Content"] {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.expect("route");
            assert_eq!(line, format!("POST {END} HTTP/1.1\r\n"));
            loop {
                line.clear();
                assert!(stream.read_line(&mut line).await.expect("header") > 0);
                if line == "\r\n" {
                    break;
                }
            }
            let expected = serde_json::to_vec(&End { token: &token }).expect("body");
            let mut body = vec![0; expected.len()];
            stream.read_exact(&mut body).await.expect("body");
            assert_eq!(body, expected);
            stream
                .write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .expect("reply");
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (result, ()) = tokio::join!(client.end_run(&token), serve);
        result.expect("ended");
    })
    .await
    .expect("cleanup deadline");
}

#[tokio::test(start_paused = true)]
async fn poll_backoff_caps_at_eight_seconds_and_pending_resets_it() {
    let mut previous = Instant::now();
    let mut waits = Vec::new();
    let result = wait_for_token(async || {
        let now = Instant::now();
        waits.push((now - previous).as_secs());
        previous = now;
        match waits.len() {
            5 => Ok(None),
            7 => Ok(Some(Zeroizing::new("a".repeat(64)))),
            _ => Err(Temporary("retry")),
        }
    })
    .await;
    assert!(result.is_ok());
    assert_eq!(waits, [2, 2, 4, 8, 8, 2, 2]);
}

#[tokio::test(start_paused = true)]
async fn poll_retries_cannot_extend_the_deadline_even_during_a_request() {
    let start = Instant::now();
    let mut attempts = 0;
    let result = wait_for_token(async || {
        attempts += 1;
        tokio::time::sleep(Duration::from_secs(11)).await;
        Err(Temporary("retry"))
    })
    .await;
    assert!(matches!(result, Err(Denied)));
    assert!(attempts > 1);
    assert_eq!(start.elapsed(), Duration::from_secs(300));
}

#[tokio::test(start_paused = true)]
async fn permanent_errors_and_denials_stop_at_once() {
    for denied in [true, false] {
        let mut attempts = 0;
        let result = wait_for_token(async || {
            attempts += 1;
            if denied {
                Err(Denied)
            } else {
                Err(Failed("invalid response"))
            }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts, 1);
    }
}
