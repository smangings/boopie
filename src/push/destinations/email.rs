//! Authenticated SMTP over implicit TLS only. Never use requester text in
//! headers or the envelope, or include SMTP replies in a failure.

use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::{
    Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::header::ContentType, transport::smtp::authentication::Credentials,
};
use serde::Deserialize;

use super::{Deliver, Failure, Notice, Push, config};
use crate::push::DELIVERY_TIMEOUT;

pub(in crate::push) struct Email {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Address,
    to: Address,
}

impl Email {
    pub(in crate::push) fn new(data: &str) -> Result<Self, String> {
        Self::with_root(data, None)
    }

    fn with_root(data: &str, test_root: Option<Certificate>) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            host: String,
            port: u16,
            username: String,
            password: String,
            from: String,
            to: String,
        }
        let c: Config = config(data)?;
        if c.port == 0
            || c.host.len() > 253
            || c.host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid SMTP host or port".into());
        }
        for field in [&c.username, &c.password, &c.from, &c.to] {
            if field.trim().is_empty() || field.chars().any(char::is_control) {
                return Err("invalid SMTP credentials or address".into());
            }
        }
        let mut relay = AsyncSmtpTransport::<Tokio1Executor>::relay(&c.host)
            .map_err(|_| "cannot configure SMTP TLS".to_string())?;
        if let Some(cert) = test_root {
            let tls = TlsParameters::builder(c.host)
                .add_root_certificate(cert)
                .build()
                .map_err(|_| "cannot configure SMTP TLS".to_string())?;
            relay = relay.tls(Tls::Wrapper(tls));
        }
        let transport = relay
            .port(c.port)
            .credentials(Credentials::new(c.username, c.password))
            .timeout(Some(DELIVERY_TIMEOUT))
            .build();
        Ok(Self {
            transport,
            from: c
                .from
                .parse()
                .map_err(|_| "invalid sender address".to_string())?,
            to: c
                .to
                .parse()
                .map_err(|_| "invalid recipient address".to_string())?,
        })
    }

    fn message(&self, push: &Push) -> Result<Message, Failure> {
        Message::builder()
            .from(self.from.clone().into())
            .to(self.to.clone().into())
            .subject("Boopie notification")
            .header(ContentType::TEXT_PLAIN)
            .body(Notice::new(push).text())
            .map_err(|_| Failure::Other)
    }
}

#[async_trait::async_trait]
impl Deliver for Email {
    fn name(&self) -> &'static str {
        "email"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        self.transport
            .send(self.message(push)?)
            .await
            .map(drop)
            .map_err(|_| Failure::Other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio_native_tls::{TlsAcceptor, native_tls};

    #[tokio::test]
    async fn smtp_verifies_tls_before_auth_and_keeps_requester_input_in_the_body() {
        const CERT: &[u8] = include_bytes!("../../../tests/fixtures/syslog-test-cert.pem");
        let key = include_bytes!("../../../tests/fixtures/syslog-test-key.pem");
        let identity = native_tls::Identity::from_pkcs8(CERT, key).expect("test identity");
        let acceptor = TlsAcceptor::from(native_tls::TlsAcceptor::new(identity).expect("TLS"));
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("listener");
        let port = listener.local_addr().expect("address").port();
        let data = serde_json::json!({"host":"localhost", "port":port, "username":"smtp-id", "password":"smtp-marker", "from":"sender@example.com", "to":"approver@example.com"}).to_string();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            assert!(
                acceptor.accept(socket).await.is_err(),
                "untrusted certificate"
            );
            let (socket, _) = listener.accept().await.expect("accept");
            let mut stream = BufReader::new(acceptor.accept(socket).await.expect("TLS handshake"));
            stream.write_all(b"220 test\r\n").await.expect("greeting");
            for (prefix, response) in [
                ("EHLO ", "250-test\r\n250 AUTH PLAIN"),
                ("AUTH PLAIN ", "235 authenticated"),
                ("MAIL FROM:<sender@example.com>", "250 ok"),
                ("RCPT TO:<approver@example.com>", "250 ok"),
                ("DATA", "354 go"),
            ] {
                let mut line = String::new();
                stream.read_line(&mut line).await.expect("command");
                assert!(line.starts_with(prefix), "expected {prefix}");
                stream
                    .write_all(format!("{response}\r\n").as_bytes())
                    .await
                    .expect("reply");
            }
            let mut message = String::new();
            while !message.ends_with("\r\n.\r\n") {
                assert_ne!(stream.read_line(&mut message).await.expect("data"), 0);
            }
            stream
                .write_all(b"250 received\r\n")
                .await
                .expect("received");
            let _ = stream.read_line(&mut String::new()).await;
            let _ = stream.write_all(b"221 bye\r\n").await;
            message
        });
        let push = Push {
            title: "Request".into(),
            body: "check\r\nBcc: injected".into(),
            priority: crate::push::Priority::High,
            click: Some("https://example.com/r/abc".into()),
        };
        let untrusted = Email::new(&data).expect("settings");
        let error = untrusted.deliver(&push).await.expect_err("TLS");
        assert_eq!(error.to_string(), "failed");
        let email = Email::with_root(&data, Some(Certificate::from_pem(CERT).expect("cert")))
            .expect("email");
        email.deliver(&push).await.expect("delivered");
        let message = server.await.expect("fixture");
        let (headers, body) = message.split_once("\r\n\r\n").expect("mail");
        assert!(headers.contains("Subject: Boopie notification") && headers.contains("text/plain"));
        assert!(!headers.contains("Request") && !headers.contains("Bcc"));
        assert!(!message.contains("smtp-marker") && !message.contains("smtp-id"));
        assert!(body.contains("[High] Request") && body.contains("https://example.com/r/abc"));
    }
}
