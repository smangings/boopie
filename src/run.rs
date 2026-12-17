//! `boopie run`: start a command with a session token and the proxy, and,
//! when asked, one secret value fetched for this request.
//!
//! The secret is placed in the command's environment. It is not written to a
//! file. The identity credential and the secret-store token are not given to
//! the command.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use ap_client::{
    CredentialQuery, DefaultProxyClient, IdentityFingerprint, MemoryConnectionStore,
    MemoryIdentityProvider, ProxyClient, Psk, PskToken, RemoteClient, RemoteClientRequest,
};
use ap_proxy_protocol::IdentityKeyPair;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::identities::credential_hash;
use crate::safe_file::{self, ReadFile};
use crate::secret_protocol::{self, SecretQuery};
use crate::util::{clean_text, random_hex, scrub_hex_runs};

const SESSION_FILE: &str = "BOOPIE_SESSION_FILE";
const PROXY_URL: &str = "BOOPIE_PROXY_URL";
const IDENTITY_FILE: &str = "BOOPIE_IDENTITY_FILE";
const RELAY_URL: &str = "BOOPIE_RELAY_URL";

pub struct ChildEnv {
    pub proxy: Option<String>,
    pub session: Option<Zeroizing<String>>,
    pub secrets: Vec<(String, Zeroizing<String>)>,
}

pub struct Pairing {
    pub psk_hex: Zeroizing<String>,
    pub fingerprint: IdentityFingerprint,
    pub hash: String,
}

pub fn check_proxy_url(url: &str) -> Result<(), String> {
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(format!("{PROXY_URL} must be http://host:port"));
    };
    if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "{PROXY_URL} must be http://host:port with no user, path, or query"
        ));
    }
    let Some((host, port)) = rest.rsplit_once(':') else {
        return Err(format!("{PROXY_URL} must include a port"));
    };
    if host.is_empty() || port.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
        return Err(format!("{PROXY_URL} must be http://host:port"));
    }
    Ok(())
}

pub fn read_session(path: &Path) -> Result<Zeroizing<String>, String> {
    let text = read_secret_file(path, SESSION_FILE)?;
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(format!(
            "{SESSION_FILE} must be 64 lowercase hex characters"
        ));
    }
    Ok(text)
}

pub fn read_pairing(path: &Path) -> Result<Pairing, String> {
    let text = read_secret_file(path, IDENTITY_FILE)?;
    if text.len() != 129 || !PskToken::looks_like_psk_token(&text) {
        return Err(format!("{IDENTITY_FILE} is not a pairing token"));
    }
    let token =
        PskToken::parse(&text).map_err(|_| format!("{IDENTITY_FILE} is not a pairing token"))?;
    let psk_hex = Zeroizing::new(token.psk().to_hex());
    let fingerprint = *token.fingerprint();
    let hash = credential_hash(&psk_hex);
    Ok(Pairing {
        psk_hex,
        fingerprint,
        hash,
    })
}

fn read_secret_file(path: &Path, label: &str) -> Result<Zeroizing<String>, String> {
    let bytes = match safe_file::read_path(path, 512)? {
        ReadFile::Bytes(bytes) => bytes,
        ReadFile::Missing => return Err(format!("{label}: missing")),
        ReadFile::Skip(why) => return Err(format!("{label}: refused ({why})")),
    };
    let mut text = String::from_utf8(bytes).map_err(|_| format!("{label}: not UTF-8"))?;
    if text.ends_with('\n') {
        text.pop();
    }
    if text.ends_with('\r') {
        text.pop();
    }
    let out = Zeroizing::new(text.clone());
    text.clear();
    Ok(out)
}

pub fn check_relay_url(url: &str) -> Result<(), String> {
    if url.starts_with("wss://") && url.len() > "wss://".len() && !url.contains(' ') {
        Ok(())
    } else {
        Err(format!("{RELAY_URL} must start with wss://"))
    }
}

/// Ask central boopie for `names`. The returned values are only in memory.
pub async fn fetch_secrets(
    proxy: Box<dyn ProxyClient>,
    pairing: &Pairing,
    names: &[String],
    cmd: &str,
    line: &str,
) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let psk = Psk::from_hex(&pairing.psk_hex)
        .map_err(|_| "identity credential is not a pairing secret".to_string())?;
    // One credential, one client fingerprint, so the broker keeps one pairing row.
    let identity = MemoryIdentityProvider::from_keypair(client_identity(&pairing.psk_hex)?);
    let store = MemoryConnectionStore::new();
    let handle = RemoteClient::connect(Box::new(identity), Box::new(store), proxy)
        .await
        .map_err(|e| relay_err(&e))?;
    let client = handle.client;
    let mut notifications = handle.notifications;
    let mut requests = handle.requests;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                n = notifications.recv() => {
                    if n.is_none() { break; }
                }
                r = requests.recv() => {
                    match r {
                        Some(RemoteClientRequest::VerifyFingerprint { reply, .. }) => {
                            let _ = reply.send(ap_client::RemoteClientFingerprintReply { approved: false });
                        }
                        None => break,
                    }
                }
            }
        }
    });
    client
        .pair_with_psk(psk, pairing.fingerprint)
        .await
        .map_err(|e| relay_err(&e))?;
    let query = SecretQuery {
        names: names.to_vec(),
        cmd: cmd.to_owned(),
        nonce: random_hex(16),
        id_hash: pairing.hash.clone(),
        line: line.to_owned(),
    };
    let encoded = secret_protocol::encode(&query)
        .map_err(|_| "cannot build the secret request".to_string())?;
    let data = client
        .request_credential(
            &CredentialQuery::Id(encoded),
            Some(Duration::from_secs(110)),
        )
        .await
        .map_err(|e| relay_err(&e))?;
    secret_protocol::values_from_credential(&data, names)
        .map_err(|_| "the reply was not the requested secrets".to_string())
}

/// Client key for this identity credential. The same secret always yields the
/// same key, so repeated runs are one fingerprint. The seed is not the
/// credential itself and is not written down.
pub(crate) fn client_identity(psk_hex: &str) -> Result<IdentityKeyPair, String> {
    let raw = Zeroizing::new(
        hex::decode(psk_hex)
            .map_err(|_| "identity credential is not a pairing secret".to_string())?,
    );
    if raw.len() != 32 {
        return Err("identity credential is not a pairing secret".into());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"boopie-client-identity-v1");
    hasher.update(raw.as_slice());
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&hasher.finalize());
    let mut cose = cose_ed25519(&seed);
    let key = IdentityKeyPair::from_cose(&cose)
        .map_err(|_| "cannot derive the client identity".to_string());
    cose.zeroize();
    seed.zeroize();
    key
}

/// COSE OKP key with the Ed25519 seed in `d`. `from_cose` reads that field.
fn cose_ed25519(seed: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 2 + 2 + 32);
    out.extend_from_slice(&[
        0xa3, // map of 3
        0x01, 0x01, // kty: OKP
        0x03, 0x27, // alg: EdDSA (-8)
        0x23, 0x58, 0x20, // d: 32 bytes
    ]);
    out.extend_from_slice(seed);
    out
}

pub fn proxy_from_env() -> Result<DefaultProxyClient, String> {
    let url = std::env::var(RELAY_URL).map_err(|_| format!("{RELAY_URL} is not set"))?;
    check_relay_url(&url)?;
    Ok(DefaultProxyClient::from_url(url))
}

fn relay_err(err: &ap_client::ClientError) -> String {
    format!(
        "the relay request failed ({})",
        clean_text(&scrub_hex_runs(&err.to_string()), 160)
    )
}

pub fn prepare(cmd: &mut Command, env: &ChildEnv) {
    for key in [
        "BWS_ACCESS_TOKEN",
        "BOOPIE_BWS_TOKEN_FILE",
        "BOOPIE_IDENTITY_FILE",
        "BOOPIE_IDENTITIES_FILE",
        "BOOPIE_SESSION_FILE",
        "AAC_TOKEN",
    ] {
        cmd.env_remove(key);
    }
    if let Some(proxy) = &env.proxy {
        cmd.env("HTTP_PROXY", proxy);
        cmd.env("http_proxy", proxy);
    }
    if let Some(session) = &env.session {
        cmd.env("BOOPIE_SESSION", session.as_str());
    }
    for (name, value) in &env.secrets {
        cmd.env(name, value.as_str());
    }
}

pub fn run_child(argv: &[OsString], env: &ChildEnv) -> ExitCode {
    let Some(program) = argv.first() else {
        eprintln!("boopie: missing command");
        return ExitCode::from(2);
    };
    let mut cmd = Command::new(program);
    cmd.args(&argv[1..]);
    prepare(&mut cmd, env);
    match cmd.status() {
        Ok(status) => ExitCode::from(child_exit_code(status)),
        Err(err) => {
            eprintln!("boopie: cannot start the command ({})", err.kind());
            ExitCode::from(start_failure_code(err.kind()))
        }
    }
}

/// The command's own exit code. A command killed by a signal gives
/// 128 + the signal number, as a shell reports it.
pub fn child_exit_code(status: std::process::ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        return u8::try_from(code).unwrap_or(1);
    }
    match status.signal() {
        Some(signal) => u8::try_from(128 + signal).unwrap_or(1),
        None => 1,
    }
}

/// 127 when the command does not exist and 126 when it cannot be run, as
/// `env` and the shell report it, so they are not taken for boopie's own codes.
pub fn start_failure_code(kind: std::io::ErrorKind) -> u8 {
    match kind {
        std::io::ErrorKind::NotFound => 127,
        std::io::ErrorKind::PermissionDenied => 126,
        _ => 1,
    }
}

/// Run `argv` in `cwd` and capture its output. Used by tests; the command
/// itself may print a secret, but this function does not write one.
pub fn capture_child(
    cwd: &Path,
    argv: &[OsString],
    env: &ChildEnv,
) -> Result<std::process::Output, String> {
    let Some(program) = argv.first() else {
        return Err("missing command".into());
    };
    let mut cmd = Command::new(program);
    cmd.args(&argv[1..]).current_dir(cwd).stdin(Stdio::null());
    prepare(&mut cmd, env);
    cmd.output()
        .map_err(|e| format!("cannot start the command ({})", e.kind()))
}

pub fn command_line_digest(argv: &[OsString]) -> Result<String, String> {
    secret_protocol::command_digest(argv).map_err(|_| "the command is empty or too long".into())
}

pub fn session_file_var() -> &'static str {
    SESSION_FILE
}

pub fn proxy_url_var() -> &'static str {
    PROXY_URL
}

pub fn identity_file_var() -> &'static str {
    IDENTITY_FILE
}

pub fn relay_url_var() -> &'static str {
    RELAY_URL
}

/// Names the client must not put into the command's environment.
pub fn secret_env_names() -> &'static [&'static str] {
    &[
        "BWS_ACCESS_TOKEN",
        "BOOPIE_IDENTITY_FILE",
        "BOOPIE_IDENTITIES_FILE",
    ]
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use super::*;
    use crate::testutil::temp_dir;

    fn write_private(path: &Path, text: &str) {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("file");
        use std::io::Write;
        writeln!(file, "{text}").expect("write");
    }

    #[test]
    fn the_command_receives_the_secret_and_nothing_is_written() {
        let dir = temp_dir("run-client");
        let secret = "value-not-on-disk";
        let token = "bws-token-canary";
        let session = "ab".repeat(32);
        let env = ChildEnv {
            proxy: Some("http://127.0.0.1:10255".into()),
            session: Some(Zeroizing::new(session.clone())),
            secrets: vec![("FOO".into(), Zeroizing::new(secret.into()))],
        };
        let script = "printf %s \"$FOO|$HTTP_PROXY|$http_proxy|$BOOPIE_SESSION|$BWS_ACCESS_TOKEN|$BOOPIE_IDENTITY_FILE\"";
        let cmd_env = env;
        // Plant a parent variable the child must not keep.
        let output = {
            let mut probe = Command::new("/bin/sh");
            probe
                .arg("-c")
                .arg(script)
                .current_dir(&dir)
                .env("BWS_ACCESS_TOKEN", token)
                .env("BOOPIE_IDENTITY_FILE", "/tmp/id");
            prepare(&mut probe, &cmd_env);
            probe.output().expect("run")
        };
        let text = String::from_utf8(output.stdout).expect("utf8");
        assert!(output.status.success(), "{text}");
        assert!(text.starts_with(secret));
        assert!(text.contains("http://127.0.0.1:10255"));
        assert!(text.contains(&session));
        assert!(!text.contains(token));
        assert!(!text.contains("/tmp/id"));
        let _ = cmd_env;
        assert!(!tree_contains(&dir, secret));
        assert!(!tree_contains(&dir, token));
    }

    #[test]
    fn session_and_pairing_files_reject_loose_permissions() {
        let dir = temp_dir("run-files");
        let session = dir.join("session");
        write_private(&session, &"cd".repeat(32));
        let got = read_session(&session).expect("session");
        assert_eq!(got.len(), 64);
        std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(read_session(&session).is_err());

        let psk = ap_client::Psk::generate();
        let fp = "ef".repeat(32);
        let token = format!("{}_{fp}", psk.to_hex());
        let id = dir.join("identity");
        write_private(&id, &token);
        let pairing = read_pairing(&id).expect("pairing");
        assert_eq!(pairing.hash, credential_hash(&psk.to_hex()));
        assert!(check_proxy_url("http://127.0.0.1:10255").is_ok());
        assert!(check_proxy_url("http://user:pass@127.0.0.1:10255").is_err());
        assert!(check_relay_url("wss://relay.example.com").is_ok());
        assert!(check_relay_url("ws://relay.example.com").is_err());
    }

    #[test]
    fn the_command_exit_code_and_signal_pass_through() {
        let dir = temp_dir("run-exit");
        let env = ChildEnv {
            proxy: None,
            session: None,
            secrets: Vec::new(),
        };
        for (script, want) in [
            ("exit 0", 0u8),
            ("exit 2", 2),
            ("exit 5", 5),
            ("exit 77", 77),
            ("kill -TERM $$", 128 + 15),
        ] {
            let argv: Vec<OsString> = ["/bin/sh", "-c", script].map(OsString::from).to_vec();
            let out = capture_child(&dir, &argv, &env).expect("run");
            assert_eq!(child_exit_code(out.status), want, "{script}");
        }
        assert_eq!(start_failure_code(std::io::ErrorKind::NotFound), 127);
        assert_eq!(
            start_failure_code(std::io::ErrorKind::PermissionDenied),
            126
        );
    }

    #[test]
    fn one_credential_keeps_one_client_fingerprint() {
        let psk = "ab".repeat(32);
        let a = client_identity(&psk)
            .expect("derive")
            .identity()
            .fingerprint();
        let b = client_identity(&psk)
            .expect("again")
            .identity()
            .fingerprint();
        assert_eq!(a, b);
        let other = client_identity(&"cd".repeat(32))
            .expect("other")
            .identity()
            .fingerprint();
        assert_ne!(a, other);
    }

    fn tree_contains(dir: &Path, needle: &str) -> bool {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() && tree_contains(&path, needle) {
                return true;
            }
            if meta.is_file()
                && let Ok(bytes) = std::fs::read(&path)
                && bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
            {
                return true;
            }
        }
        false
    }
}
