//! `boopie ssh-agent`: an SSH agent whose keys stay with the console.
//!
//! It speaks the agent protocol on a unix socket, so `ssh`, `scp`, `git`
//! over SSH, and `ssh-add -L` work unchanged with `SSH_AUTH_SOCK` pointed at
//! it. The socket can be handed on: mounted into a container, or forwarded
//! with `ssh -R`.
//!
//! - Listing identities asks the proxy for the session's SSH keys.
//! - A sign request goes to the proxy with the last
//!   `session-bind@openssh.com` the client sent on that connection. The
//!   console checks the host's signature, the key's hosts and users, asks a
//!   person when the entry says so, and signs. The private key never comes
//!   here.
//! - Adding, removing, and locking keys are refused: there are no keys here.
//!
//! The session token is sent to the proxy and nowhere else. It is not put
//! on the socket, and any copy of it in a message from the proxy is replaced
//! before it is printed.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::agent_api::{SSH_SIGN_ROUTE, SessionState, SshBind, SshSignReply, SshSignRequest};
use crate::agent_cli::{AgentEnv, call_proxy, exit, fetch_session, session_setup};
use crate::git_sign::sign_refused;
use crate::run::{self, ChildEnv};
use crate::ssh::{Bind, PublicKey, Reader, SESSION_BIND, Writer, agent};
use crate::util::random_hex;

/// What the agent asks the console. A trait so the protocol handling can be
/// tested without a proxy.
pub trait Backend: Send + Sync {
    /// The session's keys: wire blob and comment.
    fn identities(&self) -> Result<Vec<(Vec<u8>, String)>, String>;
    /// A signature blob, or why there is none.
    fn sign(&self, key_blob: &[u8], data: &[u8], bind: Option<&Bind>) -> Result<Vec<u8>, String>;
}

/// Longer than the console waits for an approval.
const SIGN_WAIT: Duration = Duration::from_secs(240);
/// Connections served at once. More are closed.
const MAX_CONNECTIONS: usize = 32;
const SOCKET_LABEL: &str = "ssh-agent --socket";

/// The proxy, with this session's token.
pub struct ProxyBackend {
    url: String,
    token: Zeroizing<String>,
}

impl ProxyBackend {
    pub fn new(url: String, token: Zeroizing<String>) -> Self {
        Self { url, token }
    }

    fn scrub(&self, text: String) -> String {
        text.replace(self.token.as_str(), "[token]")
    }
}

impl Backend for ProxyBackend {
    fn identities(&self) -> Result<Vec<(Vec<u8>, String)>, String> {
        let session = fetch_session(&self.url, &self.token).map_err(|(_, m)| self.scrub(m))?;
        if session.state != SessionState::Open {
            return Err(format!("the session is {}", session.state.as_str()));
        }
        let mut keys = Vec::new();
        for key in session.ssh_keys {
            let public = PublicKey::parse_line(&key.public_key)
                .map_err(|_| "the proxy listed a key that is not ssh-ed25519".to_string())?;
            keys.push((public.blob(), key.name));
        }
        Ok(keys)
    }

    fn sign(&self, key_blob: &[u8], data: &[u8], bind: Option<&Bind>) -> Result<Vec<u8>, String> {
        let request = SshSignRequest {
            public_key: STANDARD.encode(key_blob),
            data: STANDARD.encode(data),
            bind: bind.map(|bind| SshBind {
                host_key: STANDARD.encode(&bind.host_key),
                session_id: STANDARD.encode(&bind.session_id),
                signature: STANDARD.encode(&bind.signature),
                forwarding: bind.forwarding,
            }),
        };
        let body = serde_json::to_vec(&request).map_err(|_| "cannot encode".to_string())?;
        let reply = call_proxy(
            &self.url,
            "POST",
            SSH_SIGN_ROUTE,
            Some(&self.token),
            Some(&body),
            SIGN_WAIT,
        )
        .map_err(|e| self.scrub(e.message().to_string()))?;
        if reply.status != 200 {
            return Err(sign_refused(&reply, &self.token).1);
        }
        let signed: SshSignReply = serde_json::from_slice(&reply.body)
            .map_err(|_| "the proxy reply is not a signature".to_string())?;
        STANDARD
            .decode(signed.signature)
            .map_err(|_| "the proxy reply is not a signature".to_string())
    }
}

/// Per-connection state: the last host binding the client sent.
#[derive(Default)]
struct Connection {
    bind: Option<Bind>,
}

/// The reply to one agent message. `log` gets a line for each refusal.
fn answer(
    message: &[u8],
    conn: &mut Connection,
    backend: &dyn Backend,
    log: &mut dyn FnMut(&str),
) -> Vec<u8> {
    let failure = vec![agent::FAILURE];
    let Some((&kind, rest)) = message.split_first() else {
        return failure;
    };
    match kind {
        agent::REQUEST_IDENTITIES => match backend.identities() {
            Ok(keys) => {
                let mut w = Writer::new();
                w.u8(agent::IDENTITIES_ANSWER)
                    .u32(u32::try_from(keys.len()).unwrap_or(0));
                for (blob, comment) in &keys {
                    w.string(blob).string(comment.as_bytes());
                }
                w.into_bytes()
            }
            Err(e) => {
                log(&format!("cannot list keys: {e}"));
                failure
            }
        },
        agent::SIGN_REQUEST => {
            let mut r = Reader::new(rest);
            let (Ok(key), Ok(data), Ok(_flags)) = (r.string(), r.string(), r.u32()) else {
                return failure;
            };
            if !r.is_empty() {
                return failure;
            }
            match backend.sign(key, data, conn.bind.as_ref()) {
                Ok(signature) => {
                    let mut w = Writer::new();
                    w.u8(agent::SIGN_RESPONSE).string(&signature);
                    w.into_bytes()
                }
                Err(e) => {
                    log(&e);
                    failure
                }
            }
        }
        agent::EXTENSION => {
            let mut r = Reader::new(rest);
            match r.string() {
                Ok(name) if name == SESSION_BIND.as_bytes() => match Bind::parse(r.rest()) {
                    Ok(bind) => {
                        conn.bind = Some(bind);
                        vec![agent::SUCCESS]
                    }
                    Err(_) => failure,
                },
                _ => failure,
            }
        }
        _ => failure,
    }
}

/// Serve one client until it closes the connection.
pub fn serve_connection(
    mut stream: impl Read + Write,
    backend: &dyn Backend,
    log: &mut dyn FnMut(&str),
) {
    let mut conn = Connection::default();
    while let Ok(Some(message)) = agent::read_message(&mut stream) {
        let reply = answer(&message, &mut conn, backend, log);
        if agent::write_message(&mut stream, &reply).is_err() {
            return;
        }
    }
}

/// Accept clients until the listener fails. Each one gets a thread.
pub fn serve(listener: &UnixListener, backend: Arc<dyn Backend>) {
    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            live.fetch_sub(1, Ordering::SeqCst);
            drop(stream);
            continue;
        }
        let backend = Arc::clone(&backend);
        let live = Arc::clone(&live);
        std::thread::spawn(move || {
            serve_connection(stream, backend.as_ref(), &mut |line| {
                eprintln!("boopie ssh-agent: {line}");
            });
            live.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// How `boopie ssh-agent` was asked to run.
#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    /// Serve on this path until stopped.
    Socket(String),
    /// Start a command with `SSH_AUTH_SOCK` set, and stop when it exits.
    Command(Vec<OsString>),
}

pub fn parse_args(args: &[OsString]) -> Result<Mode, String> {
    match args.first().and_then(|a| a.to_str()) {
        Some("--socket") => match args {
            [_, path] => path
                .to_str()
                .map(|p| Mode::Socket(p.to_string()))
                .ok_or_else(|| "--socket needs a UTF-8 path".into()),
            _ => Err("--socket takes one path".into()),
        },
        Some("--") if args.len() > 1 => Ok(Mode::Command(args[1..].to_vec())),
        _ => Err("use ssh-agent --socket PATH, or ssh-agent -- <command>".into()),
    }
}

/// `boopie ssh-agent`. Returns the exit code.
pub fn main(args: &[OsString], env: &AgentEnv) -> u8 {
    let mode = match parse_args(args) {
        Ok(mode) => mode,
        Err(message) => {
            eprintln!("boopie: {message}");
            return exit::USAGE;
        }
    };
    let (url, token) = match session_setup(env) {
        Ok(found) => found,
        Err((code, message)) => {
            eprintln!("boopie: {message}");
            return code;
        }
    };
    match fetch_session(&url, &token) {
        Ok(session) if session.state == SessionState::Open => {}
        Ok(session) => {
            eprintln!("boopie: the session is {}", session.state.as_str());
            return exit::USAGE;
        }
        Err((code, message)) => {
            eprintln!("boopie: {}", message.replace(token.as_str(), "[token]"));
            return code;
        }
    }
    let session = Zeroizing::new(token.to_string());
    let backend: Arc<dyn Backend> = Arc::new(ProxyBackend::new(url, token));
    match mode {
        Mode::Socket(path) => {
            let listener = match crate::socket::bind_socket_as(SOCKET_LABEL, &path, 0o600) {
                Ok(listener) => listener,
                Err(message) => {
                    eprintln!("boopie: {message}");
                    return exit::USAGE;
                }
            };
            eprintln!("boopie ssh-agent: listening on {path}");
            serve(&listener, backend);
            exit::ERROR
        }
        Mode::Command(argv) => run_with_agent(&argv, backend, session),
    }
}

/// A private directory (mode 0700) for one socket (mode 0600), under
/// `XDG_RUNTIME_DIR` when it is set, else the temp directory.
fn private_socket() -> Result<(PathBuf, UnixListener), String> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("boopie-ssh-{}", random_hex(8)));
    std::fs::create_dir(&dir)
        .and_then(|()| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| format!("cannot make the agent directory ({})", e.kind()))?;
    let path = dir.join("agent.sock");
    let listener = UnixListener::bind(&path)
        .and_then(|listener| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(listener)
        })
        .map_err(|e| {
            let _ = std::fs::remove_dir_all(&dir);
            format!("cannot bind the agent socket ({})", e.kind())
        })?;
    Ok((path, listener))
}

fn run_with_agent(argv: &[OsString], backend: Arc<dyn Backend>, session: Zeroizing<String>) -> u8 {
    let (path, listener) = match private_socket() {
        Ok(found) => found,
        Err(message) => {
            eprintln!("boopie: {message}");
            return exit::ERROR;
        }
    };
    std::thread::spawn(move || serve(&listener, backend));
    let mut cmd = std::process::Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    run::prepare(
        &mut cmd,
        &ChildEnv {
            proxy: None,
            session: Some(session),
            secrets: Vec::new(),
        },
    );
    cmd.env("SSH_AUTH_SOCK", &path);
    let code = match cmd.status() {
        Ok(status) => run::child_exit_code(status),
        Err(err) => {
            eprintln!("boopie: cannot start the command ({})", err.kind());
            run::start_failure_code(err.kind())
        }
    };
    remove_socket(&path);
    code
}

fn remove_socket(path: &Path) {
    let _ = std::fs::remove_file(path);
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir(dir);
    }
}

/// One agent request over a socket, for tests and tools: the reply message.
pub fn request(socket: &Path, message: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = UnixStream::connect(socket)?;
    agent::write_message(&mut stream, message)?;
    agent::read_message(&mut stream)?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no reply"))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::ssh::PrivateKey;

    struct Fake {
        key: PrivateKey,
        seen: Mutex<Vec<Option<Bind>>>,
    }

    impl Backend for Fake {
        fn identities(&self) -> Result<Vec<(Vec<u8>, String)>, String> {
            Ok(vec![(self.key.public().blob(), "deploy".into())])
        }

        fn sign(&self, key: &[u8], data: &[u8], bind: Option<&Bind>) -> Result<Vec<u8>, String> {
            self.seen.lock().expect("lock").push(bind.cloned());
            if key != self.key.public().blob().as_slice() {
                return Err("not signed (denied): no such key".into());
            }
            Ok(self.key.sign(data))
        }
    }

    fn sign_request(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(agent::SIGN_REQUEST).string(key).string(data).u32(0);
        w.into_bytes()
    }

    fn bind_message(bind: &Bind) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(agent::EXTENSION).string(SESSION_BIND.as_bytes());
        let mut out = w.into_bytes();
        out.extend_from_slice(&bind.encode());
        out
    }

    #[test]
    fn the_agent_lists_keys_binds_and_signs_through_the_backend() {
        let fake = Fake {
            key: PrivateKey::from_seed(&[1; 32]),
            seen: Mutex::new(Vec::new()),
        };
        let mut conn = Connection::default();
        let mut logged = Vec::new();
        let mut log = |line: &str| logged.push(line.to_string());

        let listed = answer(&[agent::REQUEST_IDENTITIES], &mut conn, &fake, &mut log);
        let mut r = Reader::new(&listed);
        assert_eq!(r.u8().expect("type"), agent::IDENTITIES_ANSWER);
        assert_eq!(r.u32().expect("count"), 1);
        assert_eq!(r.string().expect("blob"), fake.key.public().blob());
        assert_eq!(r.string().expect("comment"), b"deploy");

        let host = PrivateKey::from_seed(&[2; 32]);
        let bind = Bind {
            host_key: host.public().blob(),
            session_id: b"sid".to_vec(),
            signature: host.sign(b"sid"),
            forwarding: false,
        };
        assert_eq!(
            answer(&bind_message(&bind), &mut conn, &fake, &mut log),
            vec![agent::SUCCESS]
        );
        let signed = answer(
            &sign_request(&fake.key.public().blob(), b"data"),
            &mut conn,
            &fake,
            &mut log,
        );
        let mut r = Reader::new(&signed);
        assert_eq!(r.u8().expect("type"), agent::SIGN_RESPONSE);
        fake.key
            .public()
            .verify(r.string().expect("sig"), b"data")
            .expect("verify");
        assert_eq!(fake.seen.lock().expect("lock")[0], Some(bind));

        let refused = answer(&sign_request(b"other", b"data"), &mut conn, &fake, &mut log);
        assert_eq!(refused, vec![agent::FAILURE]);
        for message in [
            vec![17u8],
            vec![agent::EXTENSION, 0, 0, 0, 5, b'q', b'u', b'e', b'r', b'y'],
            vec![agent::SIGN_REQUEST, 0],
            Vec::new(),
        ] {
            assert_eq!(
                answer(&message, &mut conn, &fake, &mut log),
                vec![agent::FAILURE]
            );
        }
        assert_eq!(logged, vec!["not signed (denied): no such key"]);
    }

    #[test]
    fn a_socket_serves_clients_and_the_arguments_parse() {
        let dir = crate::testutil::temp_dir("ssh-agent-socket");
        let path = dir.join("agent.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let backend: Arc<dyn Backend> = Arc::new(Fake {
            key: PrivateKey::from_seed(&[3; 32]),
            seen: Mutex::new(Vec::new()),
        });
        std::thread::spawn(move || serve(&listener, backend));
        let reply = request(&path, &[agent::REQUEST_IDENTITIES]).expect("reply");
        assert_eq!(reply[0], agent::IDENTITIES_ANSWER);

        assert_eq!(
            parse_args(&["--socket".into(), "/run/agent.sock".into()]),
            Ok(Mode::Socket("/run/agent.sock".into()))
        );
        assert_eq!(
            parse_args(&["--".into(), "ssh".into(), "host".into()]),
            Ok(Mode::Command(vec!["ssh".into(), "host".into()]))
        );
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["--".into()]).is_err());
        assert!(parse_args(&["--socket".into()]).is_err());
    }
}
