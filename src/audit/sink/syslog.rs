//! RFC 5424 messages, one local datagram each or RFC 5425 over verified TLS.
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UnixDatagram};
use tokio_native_tls::{TlsConnector, native_tls};

use super::{AuditSink, Line, SinkError};
use crate::util::rfc3339;

pub(super) struct Syslog {
    app: &'static str,
    target: Target,
}

enum Target {
    Local(PathBuf),
    Tls {
        host: String,
        port: u16,
        connector: TlsConnector,
    },
}

impl Syslog {
    pub fn new(app: &'static str, address: &str, ca: Option<&str>) -> Result<Self, String> {
        let invalid = "audit syslog: expected unix:/path or tls://host:port";
        let target = if let Some(path) = address.strip_prefix("unix:") {
            if ca.is_some() {
                return Err("audit syslog: CA requires TLS".into());
            }
            if !path.starts_with('/')
                || path.starts_with("//")
                || path.ends_with('/')
                || path.contains('\0')
                || std::os::unix::net::SocketAddr::from_pathname(path).is_err()
            {
                return Err(invalid.into());
            }
            Target::Local(path.into())
        } else {
            let addr = address.strip_prefix("tls://").ok_or(invalid)?;
            let authority = addr.parse::<http::uri::Authority>().map_err(|_| invalid)?;
            let port = authority.port_u16().filter(|&p| p != 0).ok_or(invalid)?;
            let host = authority.host().trim_matches(['[', ']']);
            if host.is_empty() || addr.contains(['@', '%']) {
                return Err(invalid.into());
            }
            let mut builder = native_tls::TlsConnector::builder();
            if let Some(path) = ca {
                let pem = std::fs::read(path).map_err(|_| "audit syslog: cannot read CA")?;
                let cert = native_tls::Certificate::from_pem(&pem)
                    .map_err(|_| "audit syslog: invalid CA")?;
                builder.add_root_certificate(cert);
            }
            let connector = builder
                .build()
                .map_err(|_| "audit syslog: cannot initialize TLS")?
                .into();
            Target::Tls {
                host: host.into(),
                port,
                connector,
            }
        };
        Ok(Self { app, target })
    }

    fn message(&self, line: &Line) -> String {
        let event = &line.record.event;
        let id = if event.len() <= 32
            && event
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            event
        } else {
            "-"
        };
        // authpriv.info, no host or process identifiers. The JSON writer
        // escapes controls in every field; never interpolate fields into SD.
        format!(
            "<86>1 {} - {} - {id} - {}",
            rfc3339(line.record.unix),
            self.app,
            line.raw
        )
    }

    fn frame(&self, line: &Line) -> String {
        let msg = self.message(line);
        format!("{} {msg}", msg.len())
    }

    async fn transmit(&self, lines: &[Line]) -> Result<(), SinkError> {
        match &self.target {
            Target::Local(path) => {
                let socket = UnixDatagram::unbound().map_err(|_| SinkError::Connect)?;
                socket.connect(path).map_err(|_| SinkError::Connect)?;
                for line in lines {
                    socket
                        .send(self.message(line).as_bytes())
                        .await
                        .map_err(|_| SinkError::Connect)?;
                }
            }
            Target::Tls {
                host,
                port,
                connector,
            } => {
                let tcp = TcpStream::connect((host.as_str(), *port))
                    .await
                    .map_err(|_| SinkError::Connect)?;
                let mut stream = connector
                    .connect(host, tcp)
                    .await
                    .map_err(|_| SinkError::Tls)?;
                for line in lines {
                    stream
                        .write_all(self.frame(line).as_bytes())
                        .await
                        .map_err(|_| SinkError::Connect)?;
                }
                stream.shutdown().await.map_err(|_| SinkError::Connect)?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl AuditSink for Syslog {
    fn kind(&self) -> &'static str {
        "syslog"
    }
    async fn send(&self, lines: &[Line]) -> Result<(), SinkError> {
        tokio::time::timeout(Duration::from_secs(10), self.transmit(lines))
            .await
            .map_err(|_| SinkError::Timeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::sink::{AuditFile, ReadResult, read_batch};
    use crate::testutil::temp_dir;
    use serde_json::json;

    #[tokio::test]
    async fn framing_and_local_delivery_preserve_exact_json() {
        let dir = temp_dir("syslog");
        let path = dir.join("socket");
        let receiver = UnixDatagram::bind(&path).expect("bind");
        let sink = Syslog::new("boopie", &format!("unix:{}", path.display()), None).expect("sink");
        let log = AuditFile::open(&dir).expect("open");
        log.write("request", json!({"reason":"a\n] <99>π"}))
            .expect("write");
        let ReadResult::Batch(batch) = read_batch(&log, None, None, 100).expect("batch") else {
            panic!("missing batch")
        };
        let line = &batch.lines[1];
        let frame = sink.frame(line);
        let (count, msg) = frame.split_once(' ').expect("count");
        assert_eq!(count, msg.len().to_string());
        assert!(!msg.contains('\n'));
        assert!(msg.ends_with(&format!(" - boopie - request - {}", line.raw)));
        sink.send(&batch.lines[1..]).await.expect("send");
        let mut buf = [0; 1024];
        let n = receiver.recv(&mut buf).await.expect("recv");
        assert_eq!(&buf[..n], msg.as_bytes());
    }

    // Public test-only identity for localhost, unrelated to any service.
    async fn tls_exchange(trusted: bool) {
        use tokio::io::AsyncReadExt;
        let identity = native_tls::Identity::from_pkcs8(
            include_bytes!("../../../tests/fixtures/syslog-test-cert.pem"),
            include_bytes!("../../../tests/fixtures/syslog-test-key.pem"),
        )
        .expect("test identity");
        let acceptor = tokio_native_tls::TlsAcceptor::from(
            native_tls::TlsAcceptor::new(identity).expect("TLS server"),
        );
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("local listener");
        let address = format!(
            "tls://localhost:{}",
            listener.local_addr().expect("address").port()
        );
        let ca = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/syslog-test-cert.pem"
        );
        let sink = Syslog::new("boopie", &address, trusted.then_some(ca)).expect("configure");
        let dir = temp_dir("tls-audit");
        let log = AuditFile::open(&dir).expect("open");
        log.write("request", json!({"reason":"π\n<5>"}))
            .expect("write");
        let ReadResult::Batch(batch) = read_batch(&log, None, None, 100).expect("read") else {
            panic!("no batch")
        };
        let server = async {
            let (socket, _) = listener.accept().await.expect("accept");
            let Ok(mut tls) = acceptor.accept(socket).await else {
                assert!(!trusted, "trusted handshake failed");
                return;
            };
            let mut wire = Vec::new();
            tls.read_to_end(&mut wire).await.expect("clean shutdown");
            assert!(trusted);
            let mut rest = wire.as_slice();
            for line in &batch.lines {
                let split = rest.iter().position(|&b| b == b' ').expect("frame");
                let size: usize = std::str::from_utf8(&rest[..split])
                    .expect("ASCII")
                    .parse()
                    .expect("count");
                let (msg, next) = rest[split + 1..].split_at(size);
                assert_eq!(msg, sink.message(line).as_bytes());
                rest = next;
            }
            assert!(rest.is_empty());
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(sink.send(&batch.lines), server)
        })
        .await
        .expect("TLS exchange");
        if trusted {
            sent.expect("send");
        } else {
            assert_eq!(sent, Err(SinkError::Tls));
        }
    }

    #[tokio::test]
    async fn tls_preserves_order_and_octet_counts_through_shutdown() {
        tls_exchange(true).await;
    }

    #[tokio::test]
    async fn tls_refuses_an_untrusted_collector() {
        tls_exchange(false).await;
    }

    #[test]
    fn refuse_unsafe_or_malformed_targets() {
        for addr in [
            "",
            "unix:relative",
            "udp://example.com:1",
            "tcp://example.com:1",
            "other://example.com:1",
            "tls://example.com",
            "tls://example.com:0",
            "tls://marker@example.com:1",
        ] {
            let Err(e) = Syslog::new("boopie", addr, None) else {
                panic!("bad address")
            };
            assert!(!e.contains("marker"));
        }
        assert!(Syslog::new("boopie", "tls://example.com:6514", None).is_ok());
        assert!(Syslog::new("boopie", "unix:/path", Some("marker")).is_err());
    }
}
