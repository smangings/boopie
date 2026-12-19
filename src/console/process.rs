//! Local-only machine issuance. One control connection owns a private data
//! listener. Its random name is a locator, never proof of authority.
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio::time::{interval, timeout};
use zeroize::Zeroizing;

use super::{Console, issuance::Budget, lock, proxy};
use crate::process_peer::{Accepted, HELLO, Incoming, MAX_RUN, Peer, TIMEOUT, trusted};
use crate::session_client::Run;
use crate::util::{random_hex, unix_now};

#[cfg(test)]
mod tests;

pub struct ProcessIssuer {
    listener: UnixListener,
    path: PathBuf,
}

impl Drop for ProcessIssuer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl ProcessIssuer {
    pub fn bind(path: &Path) -> Result<Self, &'static str> {
        // Fail at startup on unsupported kernels, not after a job arrives.
        let (probe, _other) = UnixStream::pair().map_err(|_| "cannot probe process binding")?;
        Peer::pin(&probe).map_err(|_| "BOOPIE_RUN_SOCKET requires kernel peer pidfds")?;
        if path.with_file_name("0".repeat(32)).as_os_str().len() > 107 {
            return Err("BOOPIE_RUN_SOCKET directory too long for per-run sockets");
        }
        Self::listen(path)
    }

    fn listen(path: &Path) -> Result<Self, &'static str> {
        if !trusted(path, rustix::process::geteuid().as_raw()) {
            return Err("BOOPIE_RUN_SOCKET requires a trusted console-owned directory");
        }
        // Never probe, unlink or reuse an operator or web socket.
        let listener = UnixListener::bind(path).map_err(|_| "cannot bind BOOPIE_RUN_SOCKET")?;
        let socket = Self {
            listener,
            path: path.into(),
        };
        fs::set_permissions(path, Permissions::from_mode(0o660))
            .map_err(|_| "cannot protect BOOPIE_RUN_SOCKET")?;
        Ok(socket)
    }

    pub async fn serve(self, console: Arc<Console>) {
        self.serve_with(console, UnixListener::accept).await;
    }

    async fn serve_with(
        self,
        console: Arc<Console>,
        accept: impl AsyncFnMut(&UnixListener) -> Accepted,
    ) {
        let mut incoming = Incoming::new("process issuer", accept);
        let mut runs = JoinSet::new();
        let limits = Arc::new(Mutex::new(Limits::default()));
        let dir = self.path.parent().expect("checked directory");
        loop {
            tokio::select! {
                _ = runs.join_next(), if !runs.is_empty() => (),
                control = incoming.next(&self.listener) => {
                    if runs.len() < 64 {
                        runs.spawn(control_run(
                            console.clone(), control, dir.to_owned(), limits.clone(), UnixListener::accept,
                        ));
                    }
                }
            }
        }
    }
}

// As on the TLS issuer, separate invalid traffic from valid machine keys.
#[derive(Default)]
struct Limits {
    valid: Budget<60, 30, u32>,
    invalid: Budget<60, 30, u32>,
}

struct Lease {
    console: Arc<Console>,
    id: String,
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Includes cancellation, a lost issuance reply and a dead supervisor.
        let _ = self.console.stop_session(&self.id, "process");
    }
}

async fn control_run(
    console: Arc<Console>,
    mut control: UnixStream,
    dir: PathBuf,
    limits: Arc<Mutex<Limits>>,
    accept: impl AsyncFnMut(&UnixListener) -> Accepted,
) {
    let Ok(peer) = Peer::pin(&control) else {
        return;
    };
    let handshake = async {
        control.write_all(HELLO).await?;
        let len = usize::from(control.read_u16().await?);
        if len > MAX_RUN {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = Zeroizing::new(vec![0; len]);
        control.read_exact(&mut bytes).await?;
        Ok::<_, io::Error>(bytes)
    };
    let Ok(Ok(bytes)) = timeout(TIMEOUT, handshake).await else {
        return;
    };
    let Ok(input) = serde_json::from_slice::<Run>(&bytes) else {
        return;
    };
    let admitted = if lock(&console.inner).machines.authenticates(input.key) {
        lock(&limits).valid.admit(peer.uid)
    } else {
        lock(&limits).invalid.admit(peer.uid)
    };
    if !admitted {
        console.audit_throttled(
            "issuer_rate_limit",
            "process",
            serde_json::json!({"route":"process"}),
        );
        let _ = control.write_u8(0).await;
        return;
    }
    let name = random_hex(16);
    let Ok(data) = ProcessIssuer::listen(&dir.join(&name)) else {
        return;
    };
    if !peer.matches(&control) {
        return;
    }
    let issued = console.bound_session(input.key, input.scope);
    drop(bytes);
    let Ok((id, token)) = issued else {
        let _ = control.write_u8(0).await;
        return;
    };
    let lease = Lease {
        console: console.clone(),
        id,
    };
    let token = Arc::new(token);
    let mut active = JoinSet::new();
    let mut check = interval(Duration::from_secs(1));
    let mut incoming = Incoming::new("process data", accept);
    let serve = async {
        control.write_u8(1).await?;
        control.write_all(name.as_bytes()).await?;
        loop {
            tokio::select! {
                biased;
                _ = control.read_u8() => break,
                _ = check.tick() => {
                    let inner = lock(&console.inner);
                    if !peer.live() || !inner.sessions.get(&lease.id).is_some_and(|s| s.is_open(unix_now())) {
                        break;
                    }
                }
                _ = active.join_next(), if !active.is_empty() => (),
                stream = incoming.next(&data.listener) => {
                    if active.len() >= 32 || !peer.matches(&stream) {
                        continue;
                    }
                    let Ok(slot) = console.proxy_slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let console = console.clone();
                    let token = token.clone();
                    active.spawn(async move {
                        let _slot = slot;
                        let call = proxy::handle_stream(&console, stream, Some(&token));
                        let _ = timeout(Duration::from_secs(300), call).await;
                    });
                }
            }
        }
        Ok::<_, io::Error>(())
    };
    let _ = serve.await;
    drop(data);
    active.abort_all();
    let id = lease.id.clone();
    drop(lease);
    if lock(&console.inner)
        .sessions
        .get(&id)
        .is_none_or(|s| s.stopped)
    {
        let _ = control.write_u8(1).await;
    }
}
