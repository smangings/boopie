//! Translate the Basic proxy credentials ordinary HTTPS clients send into
//! a session Bearer, only on the fixed console hop. Never dial the target.

use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::io::{AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
use zeroize::Zeroizing;

use super::ChildEnv;
use crate::console::proxy::adapter_request;
use crate::util::random_hex;

const CA_FILE: &str = "BOOPIE_PROXY_CA_FILE";
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

struct Adapter {
    console: String,
    token: Zeroizing<String>,
    auth: Zeroizing<String>,
}

/// The runtime and all its sockets live only until the child exits. There
/// is no unauthenticated fallback when the bundle or listener is unavailable.
pub(super) fn prepare(cmd: &mut Command, env: &ChildEnv) -> Result<Option<Runtime>, &'static str> {
    let Some(path) = std::env::var_os(CA_FILE) else {
        return Ok(None);
    };
    let (Some(proxy), Some(token)) = (&env.proxy, &env.session) else {
        return Err("BOOPIE_PROXY_CA_FILE requires a proxy and session");
    };
    let path = Path::new(&path);
    if !valid_bundle(path) {
        return Err("BOOPIE_PROXY_CA_FILE must be an absolute path to a public PEM bundle");
    }
    let console = proxy
        .strip_prefix("http://")
        .ok_or("invalid proxy URL")?
        .to_owned();
    let failed = "cannot start the local HTTPS proxy";
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|_| failed)?;
    let listener = runtime
        .block_on(TcpListener::bind("127.0.0.1:0"))
        .map_err(|_| failed)?;
    let addr = listener.local_addr().map_err(|_| failed)?;
    let password = Zeroizing::new(random_hex(32));
    let credentials = Zeroizing::new(format!("boopie:{}", password.as_str()));
    let auth = Zeroizing::new(format!("Basic {}", STANDARD.encode(credentials.as_bytes())));
    let url = Zeroizing::new(format!("http://{}@{addr}", credentials.as_str()));
    let adapter = Arc::new(Adapter {
        console,
        token: token.clone(),
        auth,
    });
    runtime.spawn(serve(listener, adapter));
    cmd.env("HTTPS_PROXY", url.as_str())
        .env("https_proxy", url.as_str())
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    for name in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "CURL_CA_BUNDLE",
    ] {
        cmd.env(name, path);
    }
    Ok(Some(runtime))
}

fn valid_bundle(path: &Path) -> bool {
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

async fn serve(listener: TcpListener, adapter: Arc<Adapter>) {
    let slots = Arc::new(Semaphore::new(32));
    while let Ok((client, _)) = listener.accept().await {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let adapter = Arc::clone(&adapter);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = timeout(Duration::from_secs(300), relay(client, &adapter)).await;
        });
    }
}

async fn relay(mut client: TcpStream, adapter: &Adapter) -> std::io::Result<()> {
    let auth = adapter_request(&mut client, adapter.auth.as_bytes());
    let Ok(Some(name)) = timeout(SETUP_TIMEOUT, auth).await else {
        return client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"boopie\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    };
    let mut console = timeout(SETUP_TIMEOUT, TcpStream::connect(&adapter.console)).await??;
    let request = Zeroizing::new(format!(
        "CONNECT {name}:443 HTTP/1.1\r\nHost: {name}:443\r\nProxy-Authorization: Bearer {}\r\n\r\n",
        adapter.token.as_str()
    ));
    console.write_all(request.as_bytes()).await?;
    drop(request);
    copy_bidirectional(&mut client, &mut console).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn adapter_requires_its_own_credential_before_opening_the_console_hop() {
        let console = TcpListener::bind("127.0.0.1:0").await.expect("console");
        let local = TcpListener::bind("127.0.0.1:0").await.expect("local");
        let addr = local.local_addr().expect("addr");
        let adapter = Arc::new(Adapter {
            console: console.local_addr().expect("console address").to_string(),
            token: Zeroizing::new(random_hex(32)),
            auth: Zeroizing::new(format!("Basic {}", random_hex(32))),
        });
        tokio::spawn(serve(local, adapter.clone()));
        for header in ["", "Proxy-Authorization: Basic wrong\r\n"] {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let head = format!(
                "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n{header}\r\n"
            );
            stream.write_all(head.as_bytes()).await.expect("write");
            let mut reply = String::new();
            stream.read_to_string(&mut reply).await.expect("reply");
            assert!(reply.starts_with("HTTP/1.1 407 "));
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
}
