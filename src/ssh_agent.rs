//! `boopie ssh-agent`: an SSH agent whose keys stay with the console.
//!
//! It speaks the agent protocol on a unix socket, so `ssh`, `scp`, `git`
//! over SSH, and `ssh-add -L` work unchanged with `SSH_AUTH_SOCK` pointed at
//! it. The socket can be handed on: mounted into a container, or forwarded
//! with `ssh -A`.
//!
//! - Listing identities asks the proxy for the session's SSH keys.
//! - A sign request goes to the proxy with every `session-bind@openssh.com`
//!   on that connection. The console checks the signatures, hosts and users,
//!   asks a person when the entry says so, and signs. The private key never
//!   comes here.
//! - Adding, removing, and locking keys are refused: there are no keys here.
//!
//! The session token is sent to the proxy and nowhere else. It is not put
//! on the socket, and any copy of it in a message from the proxy is replaced
//! before it is printed.

use std::ffi::OsString;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::agent_api::{SSH_SIGN_ROUTE, SessionState, SshBind, SshSignReply, SshSignRequest};
use crate::agent_cli::{AgentEnv, call_proxy, exit, fetch_session, proxy_session};
use crate::git_sign::sign_refused;
use crate::run::{self, ChildEnv};
use crate::ssh::{Bind, MAX_BINDS, PublicKey, Reader, SESSION_BIND, Writer, agent};
use crate::util::random_hex;

/// What the agent asks the console. A trait so the protocol handling can be
/// tested without a proxy.
pub trait Backend: Send + Sync {
    /// The session's keys: wire blob and comment.
    fn identities(&self) -> Result<Vec<(Vec<u8>, String)>, String>;
    /// A signature blob, or why there is none.
    fn sign(&self, key_blob: &[u8], data: &[u8], binds: &[Bind]) -> Result<Vec<u8>, String>;
}

/// Longer than the console waits for an approval.
const SIGN_WAIT: Duration = Duration::from_secs(240);
/// Connections served at once. More are closed.
const MAX_CONNECTIONS: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(10);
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

    fn sign(&self, key_blob: &[u8], data: &[u8], binds: &[Bind]) -> Result<Vec<u8>, String> {
        let request = SshSignRequest {
            public_key: STANDARD.encode(key_blob),
            data: STANDARD.encode(data),
            binds: binds
                .iter()
                .map(|bind| SshBind {
                    host_key: STANDARD.encode(&bind.host_key),
                    session_id: STANDARD.encode(&bind.session_id),
                    signature: STANDARD.encode(&bind.signature),
                    forwarding: bind.forwarding,
                })
                .collect(),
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
            return Err(sign_refused(&reply, &self.url, &self.token).1);
        }
        let signed: SshSignReply = serde_json::from_slice(&reply.body)
            .map_err(|_| "the proxy reply is not a signature".to_string())?;
        STANDARD
            .decode(signed.signature)
            .map_err(|_| "the proxy reply is not a signature".to_string())
    }
}

/// The trusted client records the first hop before handing on the socket.
/// The forwarding flag isn't signed: never let a later peer rewrite it.
#[derive(Default)]
struct Connection {
    binds: Vec<Bind>,
    failed_bind: bool,
}

impl Connection {
    fn bind(&mut self, payload: &[u8]) -> bool {
        let Ok(bind) = Bind::parse(payload) else {
            return false;
        };
        if bind.verified_host().is_err() {
            return false;
        }
        if let Some(old) = self.binds.iter().find(|b| b.session_id == bind.session_id) {
            return old.host_key == bind.host_key && old.forwarding == bind.forwarding;
        }
        if self.binds.len() >= MAX_BINDS || self.binds.last().is_some_and(|b| !b.forwarding) {
            return false;
        }
        self.binds.push(bind);
        true
    }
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
            match backend.sign(key, data, &conn.binds) {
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
                Ok(name) if name == SESSION_BIND.as_bytes() => {
                    if conn.bind(r.rest()) {
                        vec![agent::SUCCESS]
                    } else {
                        // A forwarding client can ignore FAILURE. Don't let
                        // the next peer start a shorter chain on this socket.
                        conn.failed_bind = true;
                        failure
                    }
                }
                _ => failure,
            }
        }
        _ => failure,
    }
}

/// A fresh idle deadline between frames, then one deadline for the entire
/// length prefix and body. Dripping bytes cannot extend either deadline.
struct MessageReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
    frame_timeout: Option<Duration>,
}

impl Read for MessageReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        self.stream.set_read_timeout(Some(remaining))?;
        let n = self.stream.read(buf)?;
        let now = Instant::now();
        if now >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some(timeout) = self.frame_timeout.take() {
            self.deadline = now + timeout;
        }
        Ok(n)
    }
}

fn serve_connection(
    mut stream: UnixStream,
    backend: &dyn Backend,
    idle: Duration,
    frame: Duration,
) {
    if stream.set_write_timeout(Some(frame)).is_err() {
        return;
    }
    let mut conn = Connection::default();
    loop {
        let mut reader = MessageReader {
            stream: &stream,
            deadline: Instant::now() + idle,
            frame_timeout: Some(frame),
        };
        let Ok(Some(message)) = agent::read_message(&mut reader) else {
            return;
        };
        let reply = answer(&message, &mut conn, backend, &mut |line| {
            eprintln!("boopie ssh-agent: {line}");
        });
        if agent::write_message(&mut stream, &reply).is_err() || conn.failed_bind {
            return;
        }
    }
}

fn start_client(
    stream: UnixStream,
    backend: &Arc<dyn Backend>,
    live: &Arc<AtomicUsize>,
    idle: Duration,
    frame: Duration,
) -> Option<std::thread::JoinHandle<()>> {
    if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
        live.fetch_sub(1, Ordering::SeqCst);
        eprintln!("boopie ssh-agent: connection limit reached; dropping client");
        return None;
    }
    let backend = Arc::clone(backend);
    let live = Arc::clone(live);
    Some(std::thread::spawn(move || {
        serve_connection(stream, backend.as_ref(), idle, frame);
        live.fetch_sub(1, Ordering::SeqCst);
    }))
}

/// Accept clients until the listener fails. Each one gets a thread.
pub fn serve(listener: &UnixListener, backend: Arc<dyn Backend>) {
    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        start_client(stream, &backend, &live, IDLE_TIMEOUT, MESSAGE_TIMEOUT);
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
    let (url, token) = match proxy_session(env) {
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
            profile: None,
            proxy: None,
            session: Some(session),
            secrets: Vec::new(),
            inherit_env: true,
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
    use crate::ssh::{PrivateKey, tests::host_bind};
    use std::io::Write;

    struct Fake {
        key: PrivateKey,
        seen: Mutex<Vec<Vec<Bind>>>,
    }

    impl Backend for Fake {
        fn identities(&self) -> Result<Vec<(Vec<u8>, String)>, String> {
            Ok(vec![(self.key.public().blob(), "deploy".into())])
        }

        fn sign(&self, key: &[u8], data: &[u8], binds: &[Bind]) -> Result<Vec<u8>, String> {
            self.seen.lock().expect("lock").push(binds.to_vec());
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

        let hop = host_bind(3, b"first", true);
        for _ in 0..2 {
            assert_eq!(
                answer(&bind_message(&hop), &mut conn, &fake, &mut log),
                [agent::SUCCESS]
            );
        }
        let bind = host_bind(2, b"sid", false);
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
        assert_eq!(fake.seen.lock().expect("lock")[0], [hop, bind]);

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
    fn bindings_are_verified_append_only_and_bounded() {
        let fake = Fake {
            key: PrivateKey::from_seed(&[1; 32]),
            seen: Mutex::default(),
        };
        let send = |conn: &mut Connection, bind: &Bind| {
            answer(&bind_message(bind), conn, &fake, &mut |_| {})
        };
        let hop = host_bind(2, b"first", true);
        let login = host_bind(3, b"last", false);
        let mut forged = hop.clone();
        forged.signature[20] ^= 1;
        for (first, rejected) in [
            (&hop, host_bind(2, b"first", false)),
            (&hop, host_bind(3, b"first", true)),
            (&login, hop.clone()),
            (&hop, forged),
        ] {
            let mut conn = Connection::default();
            assert_eq!(send(&mut conn, first), [agent::SUCCESS]);
            assert_eq!(send(&mut conn, first), [agent::SUCCESS]);
            assert_eq!(send(&mut conn, &rejected), [agent::FAILURE]);
            assert!(conn.failed_bind);
            assert_eq!(conn.binds, std::slice::from_ref(first));
        }
        let mut conn = Connection::default();
        for i in 0..MAX_BINDS {
            assert_eq!(
                send(&mut conn, &host_bind(2, &i.to_be_bytes(), true)),
                [agent::SUCCESS]
            );
        }
        assert_eq!(send(&mut conn, &login), [agent::FAILURE]);
        assert_eq!(conn.binds.len(), MAX_BINDS);
    }

    #[test]
    fn a_failed_first_binding_cannot_be_ignored_by_a_forwarding_client() {
        let backend: Arc<dyn Backend> = Arc::new(Fake {
            key: PrivateKey::from_seed(&[1; 32]),
            seen: Mutex::default(),
        });
        let live = Arc::new(AtomicUsize::new(0));
        let (mut client, server) = UnixStream::pair().expect("pair");
        let worker =
            start_client(server, &backend, &live, IDLE_TIMEOUT, MESSAGE_TIMEOUT).expect("slot");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let mut invalid = host_bind(2, b"hop", true);
        invalid.signature.clear();
        agent::write_message(&mut client, &bind_message(&invalid)).expect("write");
        assert_eq!(
            agent::read_message(&mut client).expect("failure"),
            Some(vec![agent::FAILURE])
        );
        assert_eq!(client.read(&mut [0]).expect("closed"), 0);
        worker.join().expect("join");
    }

    #[test]
    fn idle_and_stalled_clients_release_the_last_slot() {
        let backend: Arc<dyn Backend> = Arc::new(Fake {
            key: PrivateKey::from_seed(&[1; 32]),
            seen: Mutex::default(),
        });
        let live = Arc::new(AtomicUsize::new(MAX_CONNECTIONS - 1));
        let short = Duration::from_millis(50);
        let long = Duration::from_secs(5);
        for partial in [&[][..], &[0], &[0, 0, 0, 2, agent::SIGN_REQUEST]] {
            let (mut client, server) = UnixStream::pair().expect("pair");
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("timeout");
            client.write_all(partial).expect("write");
            let idle = if partial.is_empty() { short } else { long };
            let worker = start_client(server, &backend, &live, idle, short).expect("slot");
            assert_eq!(client.read(&mut [0]).expect("closed"), 0);
            worker.join().expect("join");
            assert_eq!(live.load(Ordering::SeqCst), MAX_CONNECTIONS - 1);
        }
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
