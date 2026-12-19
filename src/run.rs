//! `boopie run`: reuse an existing session or hold a new one behind a local proxy and,
//! when asked, secret values fetched for this request: named with
//! `--secret`, or a bundle with `--bundle`. `boopie secrets` lists what this
//! identity may ask for.
//!
//! The secret is placed in the command's environment. It is not written to a
//! file. The identity credential and the secret-store token are not given to
//! the command.

pub mod attach;
mod enforce;
mod git;
mod https;
mod temporary;

#[cfg(target_os = "linux")]
pub use temporary::run_bound;
pub use temporary::{preflight_temporary, run_temporary};

pub use enforce::network_launcher;
pub use git::git_remote_https;
#[cfg(test)]
pub(crate) use https::prepare_with_ca;

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use ap_client::{
    CredentialQuery, IdentityFingerprint, MemoryConnectionStore, MemoryIdentityProvider,
    ProxyClient, Psk, PskToken, RemoteClient, RemoteClientRequest,
};
use ap_proxy_protocol::IdentityKeyPair;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::identities::credential_hash;
use crate::safe_file::{self, ReadFile};
use crate::secret_protocol::{self, ListQuery, Listing, Mapping, Release, SecretQuery};
use crate::util::{clean_text, random_hex};

const SESSION_FILE: &str = "BOOPIE_SESSION_FILE";
const PROXY_URL: &str = "BOOPIE_PROXY_URL";
const IDENTITY_FILE: &str = "BOOPIE_IDENTITY_FILE";
const RELAY_URL: &str = "BOOPIE_RELAY_URL";

pub struct ChildEnv {
    pub profile: Option<String>,
    pub proxy: Option<String>,
    pub session: Option<Zeroizing<String>>,
    pub secrets: Vec<(String, Zeroizing<String>)>,
    /// False for `--no-inherit-env`: the command gets `PATH` and the
    /// variables above, and nothing else from this process.
    pub inherit_env: bool,
}

/// What `boopie run` or `boopie exec` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunArgs {
    pub bind_process: bool,
    pub services: Option<Vec<String>>,
    pub enforce: bool,
    pub attachment: Option<attach::Target>,
    pub release: Option<Release>,
    pub inherit_env: bool,
    git_host: Option<String>,
    /// What runs: the command as given, or `[shell, "-c", string]` with
    /// `--shell`. The command digest is taken over this.
    pub argv: Vec<OsString>,
}

impl RunArgs {
    pub fn allows_secret_only(&self) -> bool {
        self.release.is_some() && self.git_host.is_none()
    }
}

/// Parse the words after `run` or `exec`. `exec` (`allow_secrets` false)
/// refuses `--services`, `--secret` and `--bundle`. Errors are usage errors.
pub fn parse_run_args(args: &[OsString], allow_secrets: bool) -> Result<RunArgs, String> {
    let mut secrets: Vec<Mapping> = Vec::new();
    let mut bundle: Option<String> = None;
    let mut services = None;
    let mut enforce = false;
    let mut bind_process = false;
    let mut attachment = None;
    let mut inherit_env = true;
    let mut git_host = None;
    let mut shell: Option<OsString> = None;
    let mut i = 0;
    let mut saw_dd = false;
    while i < args.len() {
        let Some(flag) = args[i].to_str() else {
            return Err("options must be UTF-8".into());
        };
        i += 1;
        match flag {
            "--" => {
                saw_dd = true;
                break;
            }
            "--enforce" => {
                if !allow_secrets || enforce {
                    return Err("give --enforce once, with run only".into());
                }
                enforce = true;
            }
            "--bind-process" => {
                if !allow_secrets || bind_process || !cfg!(target_os = "linux") {
                    return Err("give --bind-process once, with run on Linux only".into());
                }
                bind_process = true;
            }
            "--services" if allow_secrets => {
                let value = args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--services needs a comma-separated list")?;
                i += 1;
                if services.is_some() || !value.split(',').all(crate::secrets::valid_name) {
                    return Err("give --services once with comma-separated service names".into());
                }
                services = Some(value.split(',').map(str::to_owned).collect());
            }
            value if value.starts_with("--attached=") => {
                return Err("give --attached TARGET as separate arguments".into());
            }
            "--attached" => {
                if allow_secrets || attachment.is_some() {
                    return Err("give --attached once, with exec only".into());
                }
                attachment = Some(attach::Target::parse(args.get(i).and_then(|s| s.to_str()))?);
                i += 1;
            }
            "--secret" | "--bundle" if !allow_secrets => {
                return Err(
                    "exec never fetches a secret; use boopie run --secret or --bundle".into(),
                );
            }
            "--secret" => {
                let spec = args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--secret needs NAME or VAR=NAME")?;
                i += 1;
                if secrets.len() >= secret_protocol::MAX_NAMES {
                    return Err(format!(
                        "at most {} --secret options",
                        secret_protocol::MAX_NAMES
                    ));
                }
                secrets.push(parse_mapping(spec));
            }
            "--bundle" => {
                let name = args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--bundle needs a bundle name")?;
                i += 1;
                if bundle.is_some() {
                    return Err("give --bundle once".into());
                }
                if !crate::secrets::valid_name(name) {
                    return Err(
                        "a bundle name is 1-64 of A-Z a-z 0-9 . _ - and starts with a letter or digit"
                            .into(),
                    );
                }
                bundle = Some(name.to_owned());
            }
            "--git-host" => {
                if git_host.is_some() {
                    return Err("give --git-host once".into());
                }
                let host = args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .filter(|name| crate::console::proxy::valid_connect_name(name))
                    .ok_or("--git-host needs a lowercase DNS name without a port")?;
                git_host = Some(host.to_owned());
                i += 1;
            }
            "--no-inherit-env" => {
                if !inherit_env {
                    return Err("give --no-inherit-env once".into());
                }
                inherit_env = false;
            }
            "--shell" => {
                let sh = args
                    .get(i)
                    .ok_or("--shell needs a shell, such as /bin/sh")?;
                i += 1;
                if shell.is_some() {
                    return Err("give --shell once".into());
                }
                if sh.is_empty() || sh.as_encoded_bytes().starts_with(b"-") {
                    return Err("--shell needs a shell, such as /bin/sh".into());
                }
                shell = Some(sh.clone());
            }
            other if other.starts_with("--git-host=") => {
                return Err("give --git-host HOST as two arguments".into());
            }
            other => return Err(format!("unknown option {}", clean_text(other, 64))),
        }
    }
    if !saw_dd || i >= args.len() {
        return Err("put the command after --".into());
    }
    if bundle.is_some() && !secrets.is_empty() {
        return Err("use --bundle or --secret, not both".into());
    }
    if bind_process && enforce {
        return Err("use either --bind-process or --enforce, not both".into());
    }
    if bind_process
        && (shell.is_some() || git_host.is_some() || bundle.is_some() || !secrets.is_empty())
    {
        return Err("--bind-process requires a direct command without --shell, --git-host, --secret or --bundle".into());
    }
    let rest = &args[i..];
    let argv = match shell {
        None => rest.to_vec(),
        Some(sh) => {
            let [line] = rest else {
                return Err("with --shell, give the command as one string after --".into());
            };
            vec![sh, OsString::from("-c"), line.clone()]
        }
    };
    let release = match bundle {
        Some(name) => Some(Release::Bundle(name)),
        None if secrets.is_empty() => None,
        None => {
            secret_protocol::check_mapping(&secrets).map_err(|err| format!("--secret: {err}"))?;
            for mapping in &secrets {
                check_client_target(&mapping.env)?;
                if git_host.is_some() {
                    git::check_target(&mapping.env)?;
                }
            }
            Some(Release::Secrets(secrets))
        }
    };
    Ok(RunArgs {
        bind_process,
        services,
        enforce,
        attachment,
        release,
        inherit_env,
        git_host,
        argv,
    })
}

// A secret must not reconfigure a nested client or become a displayed URL
// or file path. Check locally, including bundle replies from older brokers.
fn check_client_target(name: &str) -> Result<(), &'static str> {
    if matches!(
        name,
        PROXY_URL
            | SESSION_FILE
            | IDENTITY_FILE
            | RELAY_URL
            | "BOOPIE_PROFILE"
            | "BOOPIE_RUN_SOCKET"
            | "BOOPIE_RUN_UID"
            | "BOOPIE_PROXY_SOCKET"
    ) {
        return Err("client configuration variables are reserved targets");
    }
    Ok(())
}

/// `NAME`, or `VAR=NAME` to set secret `NAME` as variable `VAR`.
fn parse_mapping(spec: &str) -> Mapping {
    match spec.split_once('=') {
        Some((env, secret)) => Mapping {
            env: env.to_owned(),
            secret: secret.to_owned(),
        },
        None => Mapping::same(spec),
    }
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
    if !valid_authority(rest) {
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

// Check the raw authority too: URL parsers can silently remove whitespace,
// userinfo or backslashes that another client would interpret differently.
fn valid_authority(text: &str) -> bool {
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
    {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(&format!("http://{text}")) else {
        return false;
    };
    url.host_str().is_some() && !text.ends_with(':') && url.port() != Some(0)
}

pub fn check_relay_url(url: &str) -> Result<(), String> {
    if let Some(rest) = url.strip_prefix("wss://")
        && valid_authority(rest.split('/').next().unwrap_or_default())
        && !url.contains(['?', '#', '\\'])
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Ok(());
    }
    Err(format!(
        "{RELAY_URL} must be a wss:// URL without user information, query or fragment"
    ))
}

/// Why a request to central boopie did not return what was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayError {
    /// Central boopie said no: an unknown identity, no grant, `never`, a
    /// deny-listed identity, or an approver who denied it or did not answer.
    Denied,
    /// Anything else: the relay, the pairing, or a reply that is not right.
    Failed(String),
}

impl RelayError {
    pub fn message(&self) -> String {
        match self {
            Self::Denied => "central boopie refused the request".into(),
            Self::Failed(message) => message.clone(),
        }
    }
}

impl From<String> for RelayError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// Ask central boopie for `release`. The returned values, keyed by the
/// variable each is set as, are only in memory.
pub async fn fetch_secrets(
    proxy: Box<dyn ProxyClient>,
    pairing: &Pairing,
    release: &Release,
    cmd: &str,
    argv: &[OsString],
) -> Result<Vec<(String, Zeroizing<String>)>, RelayError> {
    let (line, len) = secret_protocol::command_line(argv);
    let query = SecretQuery {
        release: release.clone(),
        cmd: cmd.to_owned(),
        nonce: random_hex(16),
        id_hash: pairing.hash.clone(),
        line,
        // At the cap, distinguish an exact fit from an older client's preview.
        line_len: (len >= secret_protocol::MAX_COMMAND_LINE).then_some(len),
    };
    let encoded = secret_protocol::encode(&query)
        .map_err(|_| "cannot build the secret request".to_string())?;
    let data = ask(proxy, pairing, encoded, Duration::from_secs(110)).await?;
    let expected: Option<Vec<String>> = match release {
        Release::Secrets(list) => Some(list.iter().map(|m| m.env.clone()).collect()),
        Release::Bundle(_) => None,
    };
    let values = secret_protocol::values_from_credential(&data, expected.as_deref())
        .map_err(|_| RelayError::Failed("the reply was not the requested secrets".into()))?;
    for (name, _) in &values {
        check_client_target(name).map_err(|err| RelayError::Failed(err.into()))?;
    }
    Ok(values)
}

/// One explicit stdout disclosure. Never expose relay diagnostics (which may
/// include untrusted reply data), and write nothing until the full reply matches.
pub async fn read_secret(
    proxy: Box<dyn ProxyClient>,
    pairing: &Pairing,
    name: &str,
    output: &mut impl std::io::Write,
) -> Result<(), RelayError> {
    let query = secret_protocol::ReadQuery {
        name: name.to_owned(),
        nonce: random_hex(16),
        id_hash: pairing.hash.clone(),
    };
    let encoded = secret_protocol::encode_read(&query)
        .map_err(|_| "cannot build the read request".to_string())?;
    let data = ask(proxy, pairing, encoded, Duration::from_secs(110))
        .await
        .map_err(|err| match err {
            RelayError::Denied => RelayError::Denied,
            RelayError::Failed(_) => RelayError::Failed("the read request failed".into()),
        })?;
    let value = secret_protocol::read_from_credential(&data, &query)
        .map_err(|_| "invalid secret read reply".to_string())?;
    output
        .write_all(value.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| RelayError::Failed("cannot write to stdout".into()))
}

/// Ask central boopie which secrets and bundles this identity may request.
/// No value is asked for or returned.
pub async fn list_secrets(
    proxy: Box<dyn ProxyClient>,
    pairing: &Pairing,
) -> Result<Listing, RelayError> {
    let encoded = secret_protocol::encode_list(&ListQuery {
        id_hash: pairing.hash.clone(),
    })
    .map_err(|_| "cannot build the listing request".to_string())?;
    let data = ask(proxy, pairing, encoded, Duration::from_secs(30)).await?;
    secret_protocol::listing_from_credential(&data)
        .map_err(|_| RelayError::Failed("the reply was not a listing".into()))
}

/// Pair with central boopie over the relay and send one query.
async fn ask(
    proxy: Box<dyn ProxyClient>,
    pairing: &Pairing,
    encoded: String,
    timeout: Duration,
) -> Result<ap_client::CredentialData, RelayError> {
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
    client
        .request_credential(&CredentialQuery::Id(encoded), Some(timeout))
        .await
        .map_err(|e| match e {
            ap_client::ClientError::CredentialRequestFailed(ref why) if why == DENIED => {
                RelayError::Denied
            }
            other => RelayError::Failed(relay_err(&other)),
        })
}

/// What the Agent Access SDK sends back for a reply that is not approved.
const DENIED: &str = "Request denied";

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

// Transport diagnostics may contain the URL or untrusted peer data.
fn relay_err(err: &ap_client::ClientError) -> String {
    use ap_client::ClientError;
    match err {
        ClientError::ConnectionFailed(_) | ClientError::WebSocket(_) => {
            "cannot connect to the relay"
        }
        ClientError::Timeout(_) => "the relay request timed out",
        ClientError::HandshakeFailed(_) | ClientError::ProxyAuthFailed(_) => {
            "relay authentication failed"
        }
        _ => "the relay request failed",
    }
    .into()
}

pub fn prepare(cmd: &mut Command, env: &ChildEnv) {
    if !env.inherit_env {
        let path = std::env::var_os("PATH");
        cmd.env_clear();
        if let Some(path) = path {
            cmd.env("PATH", path);
        }
    } else if let Some(name) = &env.profile {
        cmd.env("BOOPIE_PROFILE", name);
    }
    for key in [
        "BWS_ACCESS_TOKEN",
        "BOOPIE_BWS_TOKEN_FILE",
        "BOOPIE_SECRET_STORES_FILE",
        "SOPS_AGE_KEY",
        "BOOPIE_IDENTITY_FILE",
        "BOOPIE_IDENTITIES_FILE",
        "BOOPIE_SESSION_FILE",
        "BOOPIE_MACHINE_KEY_FILE",
        "BOOPIE_SESSION",
        "AAC_TOKEN",
    ] {
        cmd.env_remove(key);
    }
    if let Some(proxy) = &env.proxy {
        // Keep a nested client on this session's proxy, even in a clean
        // environment or when the parent's profile is not the default.
        cmd.env(PROXY_URL, proxy);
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

/// Keep the authenticated adapter and transport guard alive for exactly the
/// launch. Finish all local setup before asking anyone to release secrets.
pub struct PreparedChild {
    cmd: Command,
    _https: Option<tokio::runtime::Runtime>,
    git: Option<git::Guard>,
    isolation: Option<enforce::Isolation>,
}

pub fn prepare_child(args: &RunArgs, env: &ChildEnv) -> Result<PreparedChild, String> {
    if args.enforce && (env.proxy.is_none() || env.session.is_some()) {
        return Err("--enforce requires a new command-scoped proxy session".into());
    }
    let (program, rest) = args.argv.split_first().ok_or("missing command")?;
    let mut cmd = Command::new(program);
    cmd.args(rest);
    prepare(&mut cmd, env);
    let ca = match args.attachment {
        Some(target) => {
            let path = target.ca_for(env.proxy.as_deref())?;
            cmd.env_remove("NO_PROXY").env_remove("no_proxy");
            path
        }
        None => std::env::var_os(https::CA_FILE).map(std::path::PathBuf::from),
    };
    let https = if env.proxy.is_some() && env.session.is_none() {
        // The command-scoped path binds its own adapter after issuance.
        let bundle = https::ca_bundle()?;
        if let Some(host) = args.git_host.as_deref() {
            let path = bundle
                .as_deref()
                .ok_or("--git-host requires BOOPIE_PROXY_CA_FILE")?;
            git::prepare(&mut cmd, env, host, path)?;
        }
        None
    } else {
        https::prepare(&mut cmd, env, args.git_host.as_deref(), ca.as_deref())?
    };
    let git = if args.git_host.is_some() {
        git::check_release(&env.secrets)?;
        Some(git::Guard::install(&mut cmd)?)
    } else {
        None
    };
    Ok(PreparedChild {
        cmd,
        _https: https,
        git,
        isolation: args.enforce.then(enforce::prepare).transpose()?,
    })
}

impl PreparedChild {
    pub fn run(mut self, secrets: &[(String, Zeroizing<String>)]) -> ExitCode {
        if self.isolation.is_some() {
            return ExitCode::from(2);
        }
        if self.git.is_some()
            && let Err(message) = git::check_release(secrets)
        {
            eprintln!("boopie: {message}");
            return ExitCode::from(2);
        }
        for (name, value) in secrets {
            self.cmd.env(name, value.as_str());
        }
        match self.cmd.status() {
            Ok(status) => ExitCode::from(child_exit_code(status)),
            Err(err) => {
                eprintln!("boopie: cannot start the command ({})", err.kind());
                ExitCode::from(start_failure_code(err.kind()))
            }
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

/// Sensitive variables the client must not inherit from the parent.
pub fn secret_env_names() -> &'static [&'static str] {
    &[
        "BWS_ACCESS_TOKEN",
        "BOOPIE_SECRET_STORES_FILE",
        "SOPS_AGE_KEY",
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
            profile: None,
            proxy: Some("http://127.0.0.1:10255".into()),
            session: Some(Zeroizing::new(session.clone())),
            secrets: vec![("FOO".into(), Zeroizing::new(secret.into()))],
            inherit_env: true,
        };
        let script = "printf %s \"$FOO|$HTTP_PROXY|$http_proxy|$BOOPIE_SESSION|$BWS_ACCESS_TOKEN|$BOOPIE_IDENTITY_FILE$BOOPIE_SECRET_STORES_FILE$SOPS_AGE_KEY\"";
        let cmd_env = env;
        // Plant a parent variable the child must not keep.
        let output = {
            let mut probe = Command::new("/bin/sh");
            probe
                .arg("-c")
                .arg(script)
                .current_dir(&dir)
                .env("BWS_ACCESS_TOKEN", token)
                .env("SOPS_AGE_KEY", "age-key-marker")
                .env("BOOPIE_SECRET_STORES_FILE", "/private/readers.json")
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
        assert!(check_relay_url("wss://127.0.0.1/relay").is_ok());
        let err = ap_client::ClientError::ConnectionFailed(format!("wss://127.0.0.1/{token}"));
        assert!(!relay_err(&err).contains(&psk.to_hex()));
    }

    #[test]
    fn the_command_exit_code_and_signal_pass_through() {
        let dir = temp_dir("run-exit");
        let env = ChildEnv {
            profile: None,
            proxy: None,
            session: None,
            secrets: Vec::new(),
            inherit_env: true,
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

    fn os(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn enforce_is_a_run_option_not_part_of_the_approved_command() {
        let args = os(&["--enforce", "--shell", "sh", "--", "true"]);
        let parsed = parse_run_args(&args, true).expect("enforced run");
        assert!(parsed.enforce);
        assert_eq!(parsed.argv, os(&["sh", "-c", "true"]));
        assert!(parse_run_args(&args, false).is_err());
        assert!(parse_run_args(&os(&["--enforce", "--enforce", "--", "true"]), true).is_err());
        for flags in [
            ["--bind-process", "--enforce"],
            ["--enforce", "--bind-process"],
        ] {
            assert!(parse_run_args(&os(&[flags[0], flags[1], "--", "true"]), true).is_err());
        }
        let plain = parse_run_args(&os(&["--", "true", "--enforce"]), true).expect("plain");
        assert!(!plain.enforce);
    }

    #[test]
    fn only_run_accepts_one_nonempty_service_list() {
        let args = os(&["--services", "first,second", "--", "true"]);
        assert_eq!(
            parse_run_args(&args, true).expect("services").services,
            Some(vec!["first".into(), "second".into()])
        );
        assert!(parse_run_args(&args, false).is_err());
        for value in [
            "",
            ",second",
            "first,",
            "first,,second",
            "first, second",
            "*",
        ] {
            assert!(parse_run_args(&os(&["--services", value, "--", "true"]), true).is_err());
        }
        assert!(
            parse_run_args(
                &os(&["--services", "one", "--services", "two", "--", "true"]),
                true
            )
            .is_err()
        );
    }

    #[test]
    fn a_secret_can_be_set_as_another_variable() {
        let got = parse_run_args(
            &os(&[
                "--secret",
                "GH_TOKEN=GITHUB_TOKEN",
                "--secret",
                "NPM_TOKEN",
                "--",
                "tool",
            ]),
            true,
        )
        .expect("parse");
        assert_eq!(
            got.release,
            Some(Release::Secrets(vec![
                Mapping {
                    env: "GH_TOKEN".into(),
                    secret: "GITHUB_TOKEN".into()
                },
                Mapping::same("NPM_TOKEN"),
            ]))
        );
        assert!(got.inherit_env);
        assert_eq!(got.argv, os(&["tool"]));
        for bad in [
            &["--secret", "A=B", "--secret", "A", "--", "tool"][..],
            &["--secret", "=B", "--", "tool"],
            &["--secret", "A=", "--", "tool"],
            &["--secret", "A=B=C", "--", "tool"],
            &["--secret", "1A", "--", "tool"],
            &["--secret"],
            &["--secret", "A", "tool"],
            &["--secret", "A", "--"],
            &["--bogus", "--", "tool"],
        ] {
            assert!(parse_run_args(&os(bad), true).is_err(), "{bad:?}");
        }
        // One secret may be set as two variables.
        assert!(
            parse_run_args(
                &os(&["--secret", "A=X", "--secret", "B=X", "--", "t"]),
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn reserved_variables_cannot_be_secret_targets() {
        let parse = |spec: &str| parse_run_args(&os(&["--secret", spec, "--", "tool"]), true);
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "BOOPIE_SESSION",
            "BOOPIE_PROXY_URL",
            "BOOPIE_PROFILE",
            "BOOPIE_RUN_SOCKET",
            "BOOPIE_RUN_UID",
            "BOOPIE_PROXY_SOCKET",
            "BOOPIE_SESSION_FILE",
            "BOOPIE_IDENTITY_FILE",
            "BOOPIE_RELAY_URL",
            "PATH",
        ] {
            assert!(parse(key).is_err_and(|e| e.contains("reserved")));
            assert!(parse(&format!("{key}=TOKEN")).is_err_and(|e| e.contains("reserved")));
            assert!(parse(&format!("VALUE={key}")).is_ok());
        }
        assert!(parse("BWS_ACCESS_TOKEN").is_ok());
        assert!(parse("AAC_TOKEN").is_ok());
    }

    #[test]
    fn a_bundle_is_one_name_and_exec_refuses_secrets() {
        let got = parse_run_args(&os(&["--bundle", "deploy", "--", "tool"]), true).expect("parse");
        assert_eq!(got.release, Some(Release::Bundle("deploy".into())));
        for bad in [
            &["--bundle", "deploy", "--secret", "A", "--", "tool"][..],
            &["--bundle", "a", "--bundle", "b", "--", "tool"],
            &["--bundle", "no spaces", "--", "tool"],
        ] {
            assert!(parse_run_args(&os(bad), true).is_err(), "{bad:?}");
        }
        assert!(parse_run_args(&os(&["--secret", "A", "--", "tool"]), false).is_err());
        assert!(parse_run_args(&os(&["--bundle", "deploy", "--", "tool"]), false).is_err());
        let exec = parse_run_args(&os(&["--no-inherit-env", "--", "tool"]), false).expect("exec");
        assert_eq!(exec.release, None);
        assert!(!exec.inherit_env);
    }

    #[test]
    fn the_digest_covers_what_the_shell_runs() {
        let plain = parse_run_args(&os(&["--", "echo hi"]), true).expect("plain");
        assert_eq!(plain.argv, os(&["echo hi"]));
        let shelled =
            parse_run_args(&os(&["--shell", "/bin/sh", "--", "echo hi"]), true).expect("shell");
        assert_eq!(shelled.argv, os(&["/bin/sh", "-c", "echo hi"]));
        let digest = command_line_digest(&shelled.argv).expect("digest");
        assert_eq!(
            digest,
            secret_protocol::command_digest(&["/bin/sh", "-c", "echo hi"]).expect("expected")
        );
        assert_ne!(
            digest,
            command_line_digest(&plain.argv).expect("plain digest")
        );
        let bash = parse_run_args(&os(&["--shell", "bash", "--", "echo hi"]), true).expect("bash");
        assert_ne!(
            digest,
            command_line_digest(&bash.argv).expect("bash digest")
        );
        for bad in [
            &["--shell", "/bin/sh", "--", "echo", "hi"][..],
            &["--shell", "--", "echo hi"],
            &["--shell", "", "--", "echo hi"],
            &["--shell", "/bin/sh", "--shell", "/bin/sh", "--", "echo hi"],
        ] {
            assert!(parse_run_args(&os(bad), true).is_err(), "{bad:?}");
        }

        let dir = temp_dir("run-shell");
        let env = ChildEnv {
            profile: None,
            proxy: None,
            session: None,
            secrets: vec![("FOO".into(), Zeroizing::new("from-store".into()))],
            inherit_env: true,
        };
        let shelled = parse_run_args(
            &os(&[
                "--shell",
                "/bin/sh",
                "--",
                "printf %s \"$FOO\" | tr a-z A-Z",
            ]),
            true,
        )
        .expect("pipe");
        let out = capture_child(&dir, &shelled.argv, &env).expect("run");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "FROM-STORE");
    }

    #[test]
    fn no_inherit_env_keeps_only_path_and_what_boopie_sets() {
        let dir = temp_dir("run-clean-env");
        let session = "ab".repeat(32);
        let env = ChildEnv {
            profile: Some("chosen".into()),
            proxy: Some("http://127.0.0.1:10255".into()),
            session: Some(Zeroizing::new(session.clone())),
            secrets: vec![("MAPPED".into(), Zeroizing::new("value".into()))],
            inherit_env: false,
        };
        let mut probe = Command::new("env");
        probe
            .current_dir(&dir)
            .env("PARENT_CANARY", "kept-only-when-inherited")
            .env("BWS_ACCESS_TOKEN", "bws-token-canary");
        prepare(&mut probe, &env);
        let out = probe.output().expect("run env");
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).expect("utf8");
        let mut keys: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split_once('=').map(|(k, _)| k))
            .collect();
        keys.sort_unstable();
        let mut want = vec![
            "BOOPIE_PROXY_URL",
            "BOOPIE_SESSION",
            "HTTP_PROXY",
            "MAPPED",
            "http_proxy",
        ];
        if std::env::var_os("PATH").is_some() {
            want.push("PATH");
        }
        want.sort_unstable();
        assert_eq!(keys, want, "{text}");
        assert!(text.contains(&session));
        assert!(!text.contains("kept-only-when-inherited"));
        assert!(!text.contains("bws-token-canary"));

        // Inherited, the same parent variable is there.
        let inherit = ChildEnv {
            inherit_env: true,
            ..env
        };
        let mut probe = Command::new("env");
        probe
            .current_dir(&dir)
            .env("PARENT_CANARY", "kept-only-when-inherited");
        prepare(&mut probe, &inherit);
        let out = probe.output().expect("run env");
        assert!(String::from_utf8_lossy(&out.stdout).contains("PARENT_CANARY="));
        assert!(String::from_utf8_lossy(&out.stdout).contains("BOOPIE_PROFILE=chosen"));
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
