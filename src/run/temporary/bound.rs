//! Process-bound command session. No bearer, proxy password or TCP hop.
use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::time::Duration;

use rustix::process::{Pid, geteuid};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::{Signals, clear_proxy, machine_file, signal_exit, supervise};
use crate::process_peer::{HELLO, MAX_RUN, Peer, SOCKET, TIMEOUT, trusted};
use crate::run::{ChildEnv, RunArgs, https, prepare};
use crate::session_client::{Client, Error, Run, RunScope};
use crate::util::random_hex;
use Error::{Failed, Usage};

struct Local(PathBuf);

impl Drop for Local {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("proxy"));
        let _ = fs::remove_dir(&self.0);
    }
}

pub fn run_bound(args: RunArgs, env: &ChildEnv) -> Result<ExitCode, Error> {
    let path = std::env::var_os(SOCKET)
        .map(PathBuf::from)
        .ok_or(Usage("set BOOPIE_RUN_SOCKET"))?;
    let uid = match std::env::var("BOOPIE_RUN_UID") {
        Err(std::env::VarError::NotPresent) => geteuid().as_raw(),
        value => value
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(Usage("expected a numeric BOOPIE_RUN_UID"))?,
    };
    if !trusted(&path, uid) {
        return Err(Usage(
            "expected BOOPIE_RUN_SOCKET in a trusted console-owned directory",
        ));
    }
    let mut cmd = Command::new(&args.argv[0]);
    cmd.args(&args.argv[1..]);
    prepare(&mut cmd, env);
    clear_proxy(&mut cmd, env.inherit_env);
    cmd.env_remove(SOCKET).env_remove("BOOPIE_RUN_UID");
    let tls = https::configure_ca(&mut cmd).map_err(Usage)?;
    let scope = args
        .services
        .map_or(RunScope::VaultDefault, RunScope::Services);
    let key = machine_file()?;
    let dir = PathBuf::from("/tmp").join(format!("boopie-{}", random_hex(16)));
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|_| Failed("cannot create private proxy directory"))?;
    let local = Local(dir);
    let socket = local.0.join("proxy");
    cmd.env("BOOPIE_PROXY_SOCKET", &socket);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Failed("cannot start session client"))?;
    runtime.block_on(async {
        let listener =
            UnixListener::bind(socket).map_err(|_| Failed("cannot bind private proxy"))?;
        let mut signals = Signals::new().map_err(|_| Failed("cannot monitor signals"))?;
        let mut session = timeout(TIMEOUT, start(&path, uid, &key, scope))
            .await
            .map_err(|_| Failed("process issuer timed out"))??;
        let result = tokio::select! {
            biased;
            sig = signals.before_spawn() => Ok(signal_exit(sig)),
            _ = std::future::ready(()) => {
                supervise(cmd, signals.termination(), |pid| session.serve(listener, pid, tls)).await
            }
        };
        // EOF ends the lease even on spawn error. Wait only for confirmation.
        let end = async {
            if session.ended {
                return Ok(1);
            }
            session.control.shutdown().await?;
            session.control.read_u8().await
        };
        if !matches!(timeout(Duration::from_secs(5), end).await, Ok(Ok(1))) {
            let _ = writeln!(
                io::stderr(),
                "boopie: could not confirm session end; check the console or wait for expiry"
            );
        }
        result
    })
}

struct Session {
    control: UnixStream,
    ended: bool,
    peer: Arc<Peer>,
    data: PathBuf,
}

async fn start(path: &Path, uid: u32, key: &Path, scope: RunScope) -> Result<Session, Error> {
    let failed = |_| Failed("cannot reach the process issuer");
    let mut control = UnixStream::connect(path).await.map_err(failed)?;
    let peer =
        Peer::pin(&control).map_err(|_| Failed("process binding requires kernel peer pidfds"))?;
    if peer.uid != uid {
        return Err(Failed("unexpected process issuer owner"));
    }
    let mut hello = [0; HELLO.len()];
    control.read_exact(&mut hello).await.map_err(failed)?;
    if hello != HELLO {
        return Err(Failed("unexpected process issuer"));
    }
    let bytes = Zeroizing::new(
        serde_json::to_vec(&Run {
            key: &Client::machine_key(key)?,
            scope,
        })
        .map_err(|_| Failed("cannot encode run"))?,
    );
    if bytes.len() > MAX_RUN {
        return Err(Usage("process run request too large"));
    }
    control
        .write_u16(bytes.len() as u16)
        .await
        .map_err(failed)?;
    control.write_all(&bytes).await.map_err(failed)?;
    drop(bytes);
    if control.read_u8().await.map_err(failed)? != 1 {
        return Err(Error::Denied);
    }
    let mut name = [0; 32];
    control.read_exact(&mut name).await.map_err(failed)?;
    if !name.iter().all(u8::is_ascii_hexdigit) {
        return Err(Failed("invalid process endpoint"));
    }
    let data = path.with_file_name(std::str::from_utf8(&name).expect("hex"));
    Ok(Session {
        control,
        ended: false,
        peer: Arc::new(peer),
        data,
    })
}

impl Session {
    async fn serve(&mut self, listener: UnixListener, child: Option<Pid>, tls: bool) {
        let Some(child) = child else { return };
        let uid = geteuid().as_raw();
        let mut active = JoinSet::new();
        // supervise owns the unreaped child. Its biased wait and this loop
        // share one task: no accept after wait returns and frees the PID.
        loop {
            tokio::select! {
                biased;
                end = self.control.read_u8() => {
                    self.ended = matches!(end, Ok(1));
                    return;
                }
                _ = active.join_next(), if !active.is_empty() => (),
                accepted = listener.accept() => {
                    let Ok((client, _)) = accepted else { return };
                    if active.len() >= 32 || !Peer::is_child(&client, child.as_raw_pid(), uid) {
                        continue;
                    }
                    let path = self.data.clone();
                    let peer = self.peer.clone();
                    active.spawn(async move {
                        let hop = async {
                            let stream = UnixStream::connect(path).await?;
                            if !peer.matches(&stream) {
                                return Err(io::ErrorKind::PermissionDenied.into());
                            }
                            Ok(stream)
                        };
                        let relay = https::relay(client, None, tls, hop);
                        let _ = timeout(Duration::from_secs(300), relay).await;
                    });
                }
            }
        }
    }
}
