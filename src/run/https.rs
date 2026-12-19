//! Translate the Basic proxy credentials ordinary HTTP(S) clients send into
//! a session Bearer, only on the fixed console hop. Never dial the target.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
use zeroize::Zeroizing;

use super::ChildEnv;
use crate::console::proxy::{AdapterError, AdapterRequest, adapter_request};
use crate::util::random_hex;

pub(super) const CA_FILE: &str = "BOOPIE_PROXY_CA_FILE";
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct Adapter {
    http: bool,
    https: bool,
    console: String,
    token: Zeroizing<String>,
    auth: Zeroizing<String>,
}

/// The runtime and all its sockets live only until the child exits. There
/// is no unauthenticated fallback when the bundle or listener is unavailable.
pub(super) fn prepare(
    cmd: &mut Command,
    env: &ChildEnv,
    git_host: Option<&str>,
    ca: Option<&Path>,
) -> Result<Option<Runtime>, &'static str> {
    // A secrets-only run has no proxy hop, even if the parent has a CA set.
    let Some(path) = ca.filter(|_| env.proxy.is_some() || env.session.is_some()) else {
        return if git_host.is_some() {
            Err("--git-host requires a proxy, session and BOOPIE_PROXY_CA_FILE")
        } else {
            Ok(None)
        };
    };
    prepare_with_ca(cmd, env, git_host, path).map(Some)
}

pub(crate) fn prepare_with_ca(
    cmd: &mut Command,
    env: &ChildEnv,
    git_host: Option<&str>,
    path: &Path,
) -> Result<Runtime, &'static str> {
    let (Some(proxy), Some(token)) = (&env.proxy, &env.session) else {
        return Err("BOOPIE_PROXY_CA_FILE requires a proxy and session");
    };
    if !valid_bundle(path) {
        return Err("BOOPIE_PROXY_CA_FILE must be an absolute path to a public PEM bundle");
    }
    set_ca(cmd, path);
    if let Some(host) = git_host {
        super::git::prepare(cmd, env, host, path)?;
    }
    let failed = "cannot start the local HTTPS proxy";
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|_| failed)?;
    let (listener, adapter) = runtime.block_on(bind(cmd, proxy, token, false, true, None))?;
    runtime.spawn(serve(listener, adapter));
    Ok(runtime)
}

pub(super) async fn bind(
    cmd: &mut Command,
    proxy: &str,
    token: &Zeroizing<String>,
    http: bool,
    https: bool,
    isolated: Option<TcpListener>,
) -> Result<(TcpListener, Arc<Adapter>), &'static str> {
    let console = proxy
        .strip_prefix("http://")
        .ok_or("invalid proxy URL")?
        .to_owned();
    let failed = "cannot start the local proxy";
    let listener = match isolated {
        Some(listener) => Ok(listener),
        None => TcpListener::bind("127.0.0.1:0").await,
    }
    .map_err(|_| failed)?;
    let addr = listener.local_addr().map_err(|_| failed)?;
    let password = Zeroizing::new(random_hex(32));
    let credentials = Zeroizing::new(format!("boopie:{}", password.as_str()));
    let auth = Zeroizing::new(format!("Basic {}", STANDARD.encode(credentials.as_bytes())));
    let url = Zeroizing::new(format!("http://{}@{addr}", credentials.as_str()));
    let adapter = Arc::new(Adapter {
        http,
        https,
        console,
        token: token.clone(),
        auth,
    });
    if http {
        cmd.env("HTTP_PROXY", url.as_str())
            .env("http_proxy", url.as_str());
    }
    if https {
        cmd.env("HTTPS_PROXY", url.as_str())
            .env("https_proxy", url.as_str());
    }
    cmd.env_remove("NO_PROXY").env_remove("no_proxy");
    Ok((listener, adapter))
}

pub(super) fn ca_bundle() -> Result<Option<PathBuf>, &'static str> {
    let path = std::env::var_os(CA_FILE).map(PathBuf::from);
    if path.as_deref().is_some_and(|p| !valid_bundle(p)) {
        return Err("BOOPIE_PROXY_CA_FILE must be an absolute path to a public PEM bundle");
    }
    Ok(path)
}

pub(super) fn configure_ca(cmd: &mut Command) -> Result<bool, &'static str> {
    let Some(path) = ca_bundle()? else {
        return Ok(false);
    };
    set_ca(cmd, &path);
    Ok(true)
}

fn set_ca(cmd: &mut Command, path: &Path) {
    for name in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "CURL_CA_BUNDLE",
    ] {
        cmd.env(name, path);
    }
}

pub(super) fn valid_bundle(path: &Path) -> bool {
    const LIMIT: u64 = 2 * 1024 * 1024;
    if !path.is_absolute() || !path.is_file() {
        return false;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file.take(LIMIT + 1).read_to_end(&mut bytes).is_err()
        || bytes.len() as u64 > LIMIT
        || bytes
            .windows(b"PRIVATE KEY".len())
            .any(|s| s == b"PRIVATE KEY")
    {
        return false;
    }
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        let Ok(cert) = cert else { return false };
        if roots.add(cert).is_err() {
            return false;
        }
    }
    !roots.is_empty()
}

pub(super) async fn serve(listener: TcpListener, adapter: Arc<Adapter>) {
    // Dropping the listener future also aborts established connections.
    let mut active = JoinSet::new();
    while let Ok((client, _)) = listener.accept().await {
        while active.try_join_next().is_some() {}
        if active.len() >= 32 {
            continue;
        }
        let adapter = Arc::clone(&adapter);
        active.spawn(async move {
            let hop = TcpStream::connect(&adapter.console);
            let _ = timeout(
                Duration::from_secs(300),
                relay(client, Some(&adapter), adapter.https, hop),
            )
            .await;
        });
    }
}

/// The Unix adapter authenticates by kernel peer identity on both hops.
/// Only the TCP adapter accepts Basic and sends a bearer.
pub(super) async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    adapter: Option<&Adapter>,
    https: bool,
    hop: impl Future<Output = std::io::Result<S>>,
) -> std::io::Result<()> {
    let auth = adapter_request(
        &mut client,
        adapter.map(|a| a.auth.as_bytes()),
        adapter.is_none_or(|a| a.http),
        https,
    );
    let request = match timeout(SETUP_TIMEOUT, auth).await {
        Ok(Ok(request)) => request,
        Ok(Err(AdapterError::Unauthenticated)) if adapter.is_some() => {
            return client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"boopie\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        }
        Ok(Err(_)) => {
            return client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
        Err(_) => return Ok(()),
    };
    let mut console = timeout(SETUP_TIMEOUT, hop).await??;
    let (head, body) = match request {
        AdapterRequest::Connect(name) => (
            format!("CONNECT {name}:443 HTTP/1.1\r\nHost: {name}:443\r\n"),
            None,
        ),
        AdapterRequest::Http { head, body } => (head, Some(body)),
    };
    let request = Zeroizing::new(match adapter {
        Some(adapter) => format!(
            "{head}Proxy-Authorization: Bearer {}\r\n\r\n",
            adapter.token.as_str()
        ),
        None => format!("{head}\r\n"),
    });
    console.write_all(request.as_bytes()).await?;
    drop(request);
    if let Some(body) = body {
        console.write_all(&body).await?;
        // Do not relay pipelined requests or trailing bytes from the child.
        tokio::io::copy(&mut console, &mut client).await?;
    } else {
        copy_bidirectional(&mut client, &mut console).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn fixture() -> (TcpListener, std::net::SocketAddr, Arc<Adapter>) {
        let console = TcpListener::bind("127.0.0.1:0").await.expect("console");
        let local = TcpListener::bind("127.0.0.1:0").await.expect("local");
        let addr = local.local_addr().expect("addr");
        let adapter = Arc::new(Adapter {
            http: true,
            https: true,
            console: console.local_addr().expect("console address").to_string(),
            token: Zeroizing::new(random_hex(32)),
            auth: Zeroizing::new(format!("Basic {}", random_hex(32))),
        });
        tokio::spawn(serve(local, adapter.clone()));
        (console, addr, adapter)
    }

    async fn request(addr: std::net::SocketAddr, head: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(head.as_bytes()).await.expect("write");
        stream.shutdown().await.expect("finish request");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.expect("reply");
        reply
    }

    #[tokio::test]
    async fn legacy_connect_is_rebuilt_for_the_console() {
        let (console, addr, adapter) = fixture().await;
        for host in ["", "Host: api.example.com\r\n"] {
            let head = format!(
                "CONNECT API.example.com:443 HTTP/1.0\r\n{host}Proxy-Authorization: {}\r\nX-Extra: ignored\r\n\r\n",
                adapter.auth.as_str()
            );
            let response = "HTTP/1.1 200 Connection Established\r\n\r\n";
            let upstream = async {
                let (mut stream, _) = console.accept().await.expect("console connection");
                let mut sent = String::new();
                stream.read_to_string(&mut sent).await.expect("CONNECT");
                let expected = format!(
                    "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Bearer {}\r\n\r\n",
                    adapter.token.as_str()
                );
                assert!(sent == expected, "unexpected console request");
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("response");
            };
            let (reply, ()) = timeout(Duration::from_secs(3), async {
                tokio::join!(request(addr, &head), upstream)
            })
            .await
            .expect("adapter relay");
            assert!(reply == response);
        }
    }

    #[tokio::test]
    async fn adapter_rejects_bad_framing_and_credentials_before_connecting() {
        let (console, addr, adapter) = fixture().await;
        let good = format!("Proxy-Authorization: {}\r\n", adapter.auth.as_str());
        let host = "Host: api.example.com:443\r\n";
        for (version, headers, status) in [
            ("1.1", host.to_owned(), 407),
            ("1.0", String::new(), 407),
            ("1.0", "Proxy-Authorization: Basic wrong\r\n".into(), 407),
            (
                "1.1",
                format!("{host}Proxy-Authorization: Basic wrong\r\n"),
                407,
            ),
            ("1.1", good.clone(), 400),
            ("1.0", format!("{good}Host: other.example.com\r\n"), 400),
            ("1.0", format!("{good}{host}{host}"), 400),
            ("1.0", good.repeat(2), 400),
            ("1.0", format!("{good}Content-Length: 1\r\n"), 400),
            ("1.0", format!("{good}Transfer-Encoding: chunked\r\n"), 400),
        ] {
            let head = format!("CONNECT api.example.com:443 HTTP/{version}\r\n{headers}\r\n");
            let reply = timeout(Duration::from_secs(3), request(addr, &head))
                .await
                .expect("adapter response");
            assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")));
            assert_eq!(reply.contains("Proxy-Authenticate:"), status == 407);
            assert!(
                !reply.contains(adapter.token.as_str()) && !reply.contains(adapter.auth.as_str())
            );
        }
        assert!(
            timeout(Duration::from_millis(50), console.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn http_rejects_ambiguous_requests_before_dialling_and_rebuilds_one_body() {
        let (console, addr, adapter) = fixture().await;
        let auth = format!("Proxy-Authorization: {}\r\n", adapter.auth.as_str());
        let url = "http://api.example.com/items";
        for (target, headers, status) in [
            (url, String::new(), 407),
            (url, "Proxy-Authorization: Basic wrong\r\n".into(), 407),
            (url, auth.repeat(2), 400),
            (url, format!("{auth}X-Boopie-Session: other\r\n"), 400),
            (url, format!("{auth}Authorization: Basic other\r\n"), 400),
            (url, format!("{auth}Host: api.example.com\r\n"), 400),
            (url, format!("{auth}Transfer-Encoding: chunked\r\n"), 400),
            (
                url,
                format!("{auth}Content-Length: 0\r\nContent-Length: 0\r\n"),
                400,
            ),
            (url, format!("{auth}Content-Length: 1048577\r\n"), 400),
            ("/.boopie/v1/session", auth.clone(), 400),
            ("/r/api.example.com/", auth.clone(), 400),
            ("http://api.example.com/metrics", auth.clone(), 400),
        ] {
            let head = format!("POST {target} HTTP/1.1\r\nHost: api.example.com\r\n{headers}\r\n");
            let reply = request(addr, &head).await;
            assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")));
            assert!(
                !reply.contains(adapter.token.as_str()) && !reply.contains(adapter.auth.as_str())
            );
        }
        assert!(
            timeout(Duration::from_millis(50), console.accept())
                .await
                .is_err()
        );
        let head = format!(
            "POST {url} HTTP/1.1\r\nHost: api.example.com\r\n{auth}Proxy-Connection: keep-alive\r\nContent-Length: 4\r\n\r\ndata"
        );
        let upstream = async {
            let (mut stream, _) = console.accept().await.expect("console");
            let expected = format!(
                "POST {url} HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\nProxy-Authorization: Bearer {}\r\n\r\ndata",
                adapter.token.as_str()
            );
            let mut sent = vec![0; expected.len()];
            stream.read_exact(&mut sent).await.expect("one request");
            assert!(sent == expected.as_bytes());
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .expect("reply");
        };
        let (reply, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(request(addr, &head), upstream)
        })
        .await
        .expect("relay");
        assert!(reply.starts_with("HTTP/1.1 204 "));
    }

    #[test]
    fn missing_ca_only_blocks_a_proxied_child() {
        use crate::run::{parse_run_args, prepare_child};
        use std::process::ExitCode;

        // Isolate the environment from other tests without mutating it in-process.
        if std::env::var_os("TEST_MISSING_CA").is_none() {
            let filter = "run::https::tests::missing_ca_only_blocks_a_proxied_child";
            let out = Command::new(std::env::current_exe().expect("test binary"))
                .args(["--exact", filter])
                .env_clear()
                .env("TEST_MISSING_CA", "1")
                .env(
                    CA_FILE,
                    crate::testutil::temp_dir("client-ca").join("missing.pem"),
                )
                .output()
                .expect("run child tests");
            assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(filter));
            return;
        }
        let mut env = ChildEnv {
            profile: None,
            proxy: None,
            session: None,
            secrets: vec![("RELEASED".into(), Zeroizing::new("dummy".into()))],
            inherit_env: true,
        };
        let check = r#"test "$RELEASED" = dummy && test -z "${HTTPS_PROXY+x}${https_proxy+x}${SSL_CERT_FILE+x}${CURL_CA_BUNDLE+x}${NODE_EXTRA_CA_CERTS+x}${REQUESTS_CA_BUNDLE+x}""#;
        let command = |script: &str| {
            parse_run_args(
                &["--".into(), "/bin/sh".into(), "-c".into(), script.into()],
                true,
            )
            .expect("command")
        };
        assert_eq!(
            prepare_child(&command(check), &env)
                .expect("unproxied")
                .run(&[]),
            ExitCode::SUCCESS
        );
        let forbidden = command("exit 99");
        env.proxy = Some("http://127.0.0.1:9".into());
        assert!(prepare_child(&forbidden, &env).is_err());
        env.session = Some(Zeroizing::new(random_hex(32)));
        assert!(prepare_child(&forbidden, &env).is_err());
        env.proxy = None;
        assert!(prepare_child(&forbidden, &env).is_err());
    }
}
