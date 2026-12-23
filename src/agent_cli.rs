//! `boopie status`, `services`, `check` and `request`: inspect access or ask
//! for a temporary window before making a call. The output of
//! `boopie secrets`, which asks central boopie instead, is rendered here too.
//!
//! Each command asks the proxy's own routes (`agent_api`) with the session
//! token and prints names, hosts, permissions, and state. It never prints the
//! token, and the proxy never sends a credential. As a last guard, any copy
//! of the token in text from the proxy is replaced before it is printed.
//!
//! Output is `-o/--output json|table|tsv|none`: a table at a terminal, JSON
//! otherwise. Exit codes are [`exit`].

use std::io::{IsTerminal, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::agent_api::{
    CHECK_ROUTE, CheckReport, CheckRequest, DECISION_HEADER, Decision, ElevationReport,
    ElevationRequest, Outcome, REQUEST_ROUTE, SESSION_ROUTE, ServiceInfo, SessionReport,
    SessionState,
};
use crate::permission::Permission;
use crate::run;
use crate::secret_protocol::Listing;
use crate::util::{clean_text, is_display_control, unix_now};

/// Stable exit codes for the agent commands.
pub mod exit {
    pub const OK: u8 = 0;
    /// The proxy could not be reached, or answered something unexpected.
    pub const ERROR: u8 = 1;
    /// A usage error, or no usable session: not set up, refused, expired, ended.
    pub const USAGE: u8 = 2;
    /// The named service is not in this session.
    pub const NOT_FOUND: u8 = 3;
    /// The policy would refuse the call (deny or rate limited).
    pub const DENIED: u8 = 5;
}

/// The variable `boopie run` sets on its command. Read when
/// `BOOPIE_SESSION_FILE` is not set, so these commands work inside `run`.
pub const SESSION_VAR: &str = "BOOPIE_SESSION";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPLY: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    Table,
    Tsv,
    None,
}

impl Format {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "json" => Some(Self::Json),
            "table" => Some(Self::Table),
            "tsv" => Some(Self::Tsv),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    /// A table when stdout is a terminal, JSON when it is piped.
    pub fn default_for_stdout() -> Self {
        if std::io::stdout().is_terminal() {
            Self::Table
        } else {
            Self::Json
        }
    }
}

/// Resolved proxy settings. May hold a bearer token; never log these.
#[derive(Clone, Default)]
pub struct AgentEnv {
    pub proxy_url: Option<String>,
    pub session_file: Option<String>,
    pub session: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Status,
    Services { name: Option<String> },
    Check { method: String, url: String },
    Request(ElevationRequest),
    SshKeys,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub command: Command,
    pub format: Option<Format>,
}

// Do not include supplied words in diagnostics, even for malformed options.
fn parse_request(args: &[String]) -> Option<Parsed> {
    let (mut service, mut tool, mut minutes, mut reason, mut format) =
        (None, None, None, None, None);
    let mut words = args.iter();
    while let Some(arg) = words.next() {
        let (key, value) = match arg.split_once('=') {
            Some(pair) => pair,
            None => (arg.as_str(), words.next()?.as_str()),
        };
        if value.starts_with('-') {
            return None;
        }
        match key {
            "--service" if service.is_none() => service = Some(value.to_owned()),
            "--tool" if tool.is_none() => tool = Some(value.to_owned()),
            "--for" if minutes.is_none() => {
                let digits = value.strip_suffix('m')?;
                if !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                minutes = Some(digits.parse().ok()?);
            }
            "--reason" if reason.is_none() => reason = Some(value.to_owned()),
            "-o" | "--output" if format.is_none() => format = Some(Format::parse(value)?),
            _ => return None,
        }
    }
    let request = ElevationRequest {
        service: service?,
        tool,
        minutes: minutes?,
        reason: reason?,
    };
    request.valid().then_some(Parsed {
        command: Command::Request(request),
        format,
    })
}

/// Parse the words after `status`, `services`, `request` or `check`. `-o` may come
/// before or after the other arguments.
pub fn parse_args(name: &str, args: &[String]) -> Result<Parsed, String> {
    if name == "request" {
        return parse_request(args).ok_or_else(|| "request needs --service NAME [--tool NAME] --for 1m..120m --reason TEXT (1–240 bytes, no secrets or controls)".into());
    }
    let (format, words) = split_output(args)?;
    let command = match (name, words.as_slice()) {
        ("status", []) => Command::Status,
        ("ssh-keys", []) => Command::SshKeys,
        ("services", []) => Command::Services { name: None },
        ("services", [one]) => Command::Services {
            name: Some(one.clone()),
        },
        ("check", [method, url]) => Command::Check {
            method: method.to_ascii_uppercase(),
            url: url.clone(),
        },
        ("status", _) => return Err("status takes no arguments".into()),
        ("ssh-keys", _) => return Err("ssh-keys takes no arguments".into()),
        ("services", _) => return Err("services takes at most one service name".into()),
        ("check", _) => return Err("check needs <METHOD> <URL>".into()),
        _ => return Err(format!("unknown command {name}")),
    };
    Ok(Parsed { command, format })
}

/// For a command whose only option is `-o`, such as `secrets`.
pub fn parse_output_only(name: &str, args: &[String]) -> Result<Option<Format>, String> {
    let (format, words) = split_output(args)?;
    if !words.is_empty() {
        return Err(format!("{name} takes no arguments"));
    }
    Ok(format)
}

/// `-o` / `--output` and the other words, in order.
pub(crate) fn split_output(args: &[String]) -> Result<(Option<Format>, Vec<String>), String> {
    let mut format = None;
    let mut words = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let value = if arg == "-o" || arg == "--output" {
            i += 1;
            Some(
                args.get(i)
                    .ok_or_else(|| format!("{arg} needs json, table, tsv, or none"))?
                    .as_str(),
            )
        } else {
            arg.strip_prefix("--output=")
        };
        if let Some(value) = value {
            if format.is_some() {
                return Err("give --output once".into());
            }
            format = Some(Format::parse(value).ok_or_else(|| {
                format!("--output must be json, table, tsv, or none, not {value}")
            })?);
        } else if arg.starts_with('-') && arg.len() > 1 {
            return Err(format!("unknown option {arg}"));
        } else {
            words.push(arg.to_string());
        }
        i += 1;
    }
    Ok((format, words))
}

/// What a command printed, and its exit code. `stdout` and `stderr` have
/// already had the session token replaced.
pub struct Ran {
    pub code: u8,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_command(env: &AgentEnv, command: &Command, format: Format) -> Ran {
    // Scrub the very token sent, even if its file rotates during a request.
    let session = session_token(env);
    let (code, stdout, stderr) = match command {
        Command::Status => status(env, &session, format),
        Command::Services { name } => services(env, &session, name.as_deref(), format),
        Command::Check { method, url } => check(env, &session, method, url, format),
        Command::Request(input) => request(env, &session, input, format),
        Command::SshKeys => ssh_keys(env, &session, format),
    };
    let scrub = |text: String| match &session {
        Ok(Some((token, _))) if text.contains(token.as_str()) => {
            text.replace(token.as_str(), "[token]")
        }
        _ => text,
    };
    Ran {
        code,
        stdout: scrub(stdout),
        stderr: scrub(stderr),
    }
}

/// Print what [`run_command`] returned.
pub fn emit(ran: &Ran) -> u8 {
    let _ = std::io::stdout().write_all(ran.stdout.as_bytes());
    let _ = std::io::stderr().write_all(ran.stderr.as_bytes());
    ran.code
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    File,
    Env,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Self::File => "BOOPIE_SESSION_FILE",
            Self::Env => SESSION_VAR,
        }
    }
}

type Session = Result<Option<(Zeroizing<String>, Source)>, String>;

/// Read the resolved session source. `Ok(None)` when neither is set.
fn session_token(env: &AgentEnv) -> Session {
    if let Some(path) = &env.session_file {
        return run::read_session(Path::new(path)).map(|token| Some((token, Source::File)));
    }
    let Some(value) = &env.session else {
        return Ok(None);
    };
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("{SESSION_VAR} must be 64 lowercase hex characters"));
    }
    Ok(Some((Zeroizing::new(value.clone()), Source::Env)))
}

/// The session token for `boopie run` and `boopie exec`, read the same way
/// as for these commands.
pub fn read_token(env: &AgentEnv) -> Result<Option<Zeroizing<String>>, String> {
    session_token(env).map(|found| found.map(|(token, _)| token))
}

fn setup_hint() -> String {
    format!(
        "set {} and {} (or {SESSION_VAR})",
        run::proxy_url_var(),
        run::session_file_var()
    )
}

/// Proxy URL and token, or the exit code and message for a missing one.
fn session_setup<'a>(
    env: &'a AgentEnv,
    session: &'a Session,
) -> Result<(&'a str, &'a str), (u8, String)> {
    let Some(url) = &env.proxy_url else {
        return Err((exit::USAGE, setup_hint()));
    };
    run::check_proxy_url(url).map_err(|e| (exit::USAGE, e))?;
    match session {
        Ok(Some((token, _))) => Ok((url, token)),
        Ok(None) => Err((exit::USAGE, setup_hint())),
        Err(e) => Err((exit::USAGE, e.clone())),
    }
}

pub(crate) struct Reply {
    pub status: u16,
    pub decision: Option<Decision>,
    pub body: Vec<u8>,
}

impl Reply {
    pub(crate) fn text(&self) -> String {
        clean_text(&String::from_utf8_lossy(&self.body), 200)
    }
}

pub(crate) enum CallError {
    /// Nothing answered at the proxy address.
    Unreachable(String),
    /// Something answered, but not with HTTP this client can read.
    Garbled(String),
}

impl CallError {
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Unreachable(m) | Self::Garbled(m) => m,
        }
    }
}

/// One request to the proxy's own routes. The token is sent in
/// `Proxy-Authorization` and is not kept after the write.
fn call(
    proxy_url: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Reply, CallError> {
    let wait = if path == REQUEST_ROUTE {
        Duration::from_secs(190)
    } else {
        IO_TIMEOUT
    };
    call_wait(proxy_url, method, path, token, body, wait)
}

fn call_wait(
    proxy_url: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
    wait: Duration,
) -> Result<Reply, CallError> {
    let authority = proxy_url.strip_prefix("http://").unwrap_or(proxy_url);
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| CallError::Unreachable("the proxy URL has no port".into()))?;
    let port: u16 = port
        .parse()
        .map_err(|_| CallError::Unreachable("the proxy URL has no port".into()))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<_> = (bare, port)
        .to_socket_addrs()
        .map_err(|e| CallError::Unreachable(format!("cannot resolve the proxy ({})", e.kind())))?
        .collect();
    let mut sock = None;
    let mut last = String::from("no address");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last = format!("{}", e.kind()),
        }
    }
    let mut sock =
        sock.ok_or_else(|| CallError::Unreachable(format!("the proxy does not answer ({last})")))?;
    let io = |e: std::io::Error| CallError::Unreachable(format!("proxy connection ({})", e.kind()));
    sock.set_read_timeout(Some(IO_TIMEOUT)).map_err(io)?;
    sock.set_write_timeout(Some(IO_TIMEOUT)).map_err(io)?;
    let mut head = Zeroizing::new(format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\n"
    ));
    if let Some(token) = token {
        head.push_str("Proxy-Authorization: Bearer ");
        head.push_str(token);
        head.push_str("\r\n");
    }
    if let Some(body) = body {
        head.push_str("Content-Type: application/json\r\n");
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    sock.write_all(head.as_bytes()).map_err(io)?;
    if let Some(body) = body {
        sock.write_all(body).map_err(io)?;
    }
    drop(head);
    let mut raw = Vec::new();
    if wait > IO_TIMEOUT {
        // One submission only. Bound the whole read, including a slow trickle.
        let deadline = std::time::Instant::now() + wait;
        let mut buf = [0; 4096];
        while raw.len() <= MAX_REPLY {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(CallError::Unreachable("approval wait ended".into()));
            }
            sock.set_read_timeout(Some(left)).map_err(io)?;
            let n = sock.read(&mut buf).map_err(io)?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
    } else {
        sock.take(MAX_REPLY as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(io)?;
    }
    if raw.len() > MAX_REPLY {
        return Err(CallError::Garbled("the proxy reply is too large".into()));
    }
    parse_reply(&raw)
}

fn parse_reply(raw: &[u8]) -> Result<Reply, CallError> {
    let garbled = || CallError::Garbled("the proxy reply is not HTTP".into());
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(garbled)?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| garbled())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(garbled)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(garbled());
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(garbled)?;
    let mut decision = None;
    let mut length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        if name == DECISION_HEADER {
            decision = Decision::parse(value.trim());
        } else if name == "content-length" {
            length = value.trim().parse::<usize>().ok();
        }
    }
    let mut body = raw[end + 4..].to_vec();
    if let Some(length) = length {
        if body.len() < length {
            return Err(CallError::Garbled("the proxy reply ended early".into()));
        }
        body.truncate(length);
    }
    Ok(Reply {
        status,
        decision,
        body,
    })
}

/// The exit code and message for a reply that is not a 200.
pub(crate) fn refused(reply: &Reply) -> (u8, String) {
    match (reply.status, reply.decision) {
        (407, Some(Decision::Unauthenticated)) => (
            exit::USAGE,
            "the proxy refused the session token (unauthenticated)".into(),
        ),
        (400, Some(Decision::BadRequest)) => (exit::USAGE, reply.text()),
        (404, Some(Decision::NotFound)) => (
            exit::ERROR,
            "the proxy has no agent routes; it may be an older boopie".into(),
        ),
        (status, Some(decision)) => (
            exit::ERROR,
            format!(
                "the proxy answered {status} ({}): {}",
                decision.as_str(),
                reply.text()
            ),
        ),
        (status, None) => (
            exit::ERROR,
            format!("the proxy answered {status} without {DECISION_HEADER}; it may not be boopie"),
        ),
    }
}

fn request(
    env: &AgentEnv,
    session: &Session,
    input: &ElevationRequest,
    format: Format,
) -> (u8, String, String) {
    let (url, token) = match session_setup(env, session) {
        Ok(pair) => pair,
        Err((code, msg)) => return fail(code, &msg),
    };
    if !input.valid() {
        return fail(exit::USAGE, "invalid window request");
    }
    let body = serde_json::to_vec(input).expect("serializable request");
    let uncertain = || {
        fail(
            exit::ERROR,
            "no confirmed decision; check access before requesting again",
        )
    };
    let Ok(reply) = call(url, "POST", REQUEST_ROUTE, Some(token), Some(&body)) else {
        return uncertain();
    };
    // Never print a response body or a reflected reason, even from an older proxy.
    match (reply.status, reply.decision) {
        (200, None) => (),
        (403, Some(Decision::ApprovalTimeout)) => return fail(exit::DENIED, "approval timed out"),
        (403, Some(Decision::ApprovalDenied)) => {
            return fail(exit::DENIED, "approval denied or cancelled");
        }
        (403, _) => return fail(exit::DENIED, "window request refused"),
        (407, _) => return fail(exit::USAGE, "session refused"),
        (400, _) => return fail(exit::USAGE, "invalid window request"),
        (404, _) => return fail(exit::ERROR, "proxy does not support requests"),
        (503, _) => return fail(exit::ERROR, "window requests unavailable"),
        _ => return uncertain(),
    }
    let Ok(report) = serde_json::from_slice::<ElevationReport>(&reply.body) else {
        return uncertain();
    };
    let rows = [("until", crate::util::rfc3339(report.until_unix))];
    let output = match format {
        Format::Json => json_line(&report),
        Format::Table => kv_table(&rows),
        Format::Tsv => kv_tsv(&rows),
        Format::None => String::new(),
    };
    (exit::OK, output, String::new())
}

pub(crate) fn fetch_session(url: &str, token: &str) -> Result<SessionReport, (u8, String)> {
    let reply = call(url, "GET", SESSION_ROUTE, Some(token), None)
        .map_err(|e| (exit::ERROR, e.message().to_string()))?;
    if reply.status != 200 {
        return Err(refused(&reply));
    }
    serde_json::from_slice(&reply.body).map_err(|_| {
        (
            exit::ERROR,
            "the proxy reply is not a session report".into(),
        )
    })
}

/// Proxy URL and token for ssh-agent and git sign.
pub(crate) fn proxy_session(env: &AgentEnv) -> Result<(String, Zeroizing<String>), (u8, String)> {
    let session = session_token(env);
    let Some(url) = &env.proxy_url else {
        return Err((exit::USAGE, setup_hint()));
    };
    run::check_proxy_url(url).map_err(|e| (exit::USAGE, e))?;
    match session {
        Ok(Some((token, _))) => Ok((url.clone(), token)),
        Ok(None) => Err((exit::USAGE, setup_hint())),
        Err(e) => Err((exit::USAGE, e)),
    }
}

/// One request to the proxy, waiting up to `wait` for the reply.
pub(crate) fn call_proxy(
    proxy_url: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
    wait: Duration,
) -> Result<Reply, CallError> {
    call_wait(proxy_url, method, path, token, body, wait)
}

fn ssh_keys(env: &AgentEnv, session: &Session, format: Format) -> (u8, String, String) {
    let (url, token) = match session_setup_pair(env, session) {
        Ok(pair) => pair,
        Err((code, msg)) => return fail(code, &msg),
    };
    let report = match fetch_session(url, token) {
        Ok(report) => report,
        Err((code, msg)) => return fail(code, &msg),
    };
    let output = match format {
        Format::Json => json_line(&report.ssh_keys),
        Format::Table | Format::Tsv | Format::None => {
            let mut lines = Vec::new();
            for key in &report.ssh_keys {
                lines.push(format!("{} {}", key.name, key.fingerprint));
            }
            if lines.is_empty() {
                "no SSH keys in this session\n".into()
            } else {
                format!("{}\n", lines.join("\n"))
            }
        }
    };
    (exit::OK, output, String::new())
}

fn session_setup_pair<'a>(
    env: &'a AgentEnv,
    session: &'a Session,
) -> Result<(&'a str, &'a str), (u8, String)> {
    let Some(url) = &env.proxy_url else {
        return Err((exit::USAGE, setup_hint()));
    };
    run::check_proxy_url(url).map_err(|e| (exit::USAGE, e))?;
    match session {
        Ok(Some((token, _))) => Ok((url, token)),
        Ok(None) => Err((exit::USAGE, setup_hint())),
        Err(e) => Err((exit::USAGE, e.clone())),
    }
}

fn fail(code: u8, message: &str) -> (u8, String, String) {
    (code, String::new(), format!("boopie: {message}\n"))
}

// ---- status ----------------------------------------------------------------

#[derive(Serialize)]
struct StatusReport {
    /// `open`, `expired`, `ended`, `not_configured`, `refused`,
    /// `proxy_down`, or `error`.
    state: &'static str,
    proxy_url: Option<String>,
    token_source: Option<&'static str>,
    session_file: Option<String>,
    /// `up`, `down`, or `unknown` when it was not asked.
    proxy: &'static str,
    session: Option<SessionSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Serialize)]
struct SessionSummary {
    id: String,
    label: String,
    vault: String,
    state: SessionState,
    ends_unix: u64,
    ends: String,
    services: usize,
}

fn status(env: &AgentEnv, session: &Session, format: Format) -> (u8, String, String) {
    let mut report = StatusReport {
        state: "not_configured",
        proxy_url: None,
        token_source: None,
        session_file: None,
        proxy: "unknown",
        session: None,
        message: None,
    };
    let code = status_into(env, session, &mut report);
    let stdout = match format {
        Format::Json => json_line(&report),
        Format::Table => kv_table(&status_rows(&report)),
        Format::Tsv => kv_tsv(&status_rows(&report)),
        Format::None => String::new(),
    };
    (code, stdout, String::new())
}

fn status_into(env: &AgentEnv, session: &Session, report: &mut StatusReport) -> u8 {
    let Some(url) = &env.proxy_url else {
        report.message = Some(setup_hint());
        return exit::USAGE;
    };
    if let Err(e) = run::check_proxy_url(url) {
        report.message = Some(e);
        return exit::USAGE;
    }
    report.proxy_url = Some(url.clone());
    let token = match session {
        Ok(found) => found.as_ref(),
        Err(e) => {
            report.message = Some(e.clone());
            None
        }
    };
    if let Some((_, source)) = token {
        report.token_source = Some(source.name());
        report.session_file.clone_from(&env.session_file);
    }
    let reply = call(
        url,
        "GET",
        SESSION_ROUTE,
        token.map(|(t, _)| t.as_str()),
        None,
    );
    let reply = match reply {
        Ok(reply) => reply,
        Err(CallError::Unreachable(message)) => {
            report.proxy = "down";
            if token.is_some() {
                report.state = "proxy_down";
                report.message = Some(message);
                return exit::ERROR;
            }
            report.message.get_or_insert_with(setup_hint);
            return exit::USAGE;
        }
        Err(CallError::Garbled(message)) => {
            report.proxy = "up";
            report.state = "error";
            report.message = Some(message);
            return exit::ERROR;
        }
    };
    report.proxy = "up";
    if token.is_none() {
        report.message.get_or_insert_with(setup_hint);
        return exit::USAGE;
    }
    if reply.status != 200 {
        let (code, message) = refused(&reply);
        report.state = if reply.decision == Some(Decision::Unauthenticated) {
            "refused"
        } else {
            "error"
        };
        report.message = Some(message);
        return code;
    }
    let Ok(session) = serde_json::from_slice::<SessionReport>(&reply.body) else {
        report.state = "error";
        report.message = Some("the proxy reply is not a session report".into());
        return exit::ERROR;
    };
    report.state = session.state.as_str();
    let code = if session.state == SessionState::Open {
        exit::OK
    } else {
        report.message = Some(closed_message(session.state));
        exit::USAGE
    };
    report.session = Some(SessionSummary {
        services: session.services.len(),
        id: session.id,
        label: session.label,
        vault: session.vault,
        state: session.state,
        ends_unix: session.ends_unix,
        ends: session.ends,
    });
    code
}

fn closed_message(state: SessionState) -> String {
    match state {
        SessionState::Expired => {
            "the session has expired; the operator can move its end time".into()
        }
        _ => "the session has ended; ask the operator for a new one".into(),
    }
}

fn status_rows(report: &StatusReport) -> Vec<(&'static str, String)> {
    let opt = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
    let mut rows = vec![
        ("state", report.state.to_string()),
        ("proxy_url", opt(&report.proxy_url)),
        ("proxy", report.proxy.to_string()),
        (
            "token_source",
            report.token_source.unwrap_or("-").to_string(),
        ),
        ("session_file", opt(&report.session_file)),
    ];
    let session = report.session.as_ref();
    rows.push(("session", session.map_or("-".into(), |s| s.id.clone())));
    rows.push(("label", session.map_or("-".into(), |s| s.label.clone())));
    rows.push(("vault", session.map_or("-".into(), |s| s.vault.clone())));
    rows.push((
        "ends",
        session.map_or("-".into(), |s| {
            format!("{} ({})", s.ends, relative(s.ends_unix, unix_now()))
        }),
    ));
    rows.push((
        "services",
        session.map_or("-".into(), |s| s.services.to_string()),
    ));
    rows.push(("message", opt(&report.message)));
    rows
}

fn relative(at: u64, now: u64) -> String {
    let (secs, later) = if at >= now {
        (at - now, true)
    } else {
        (now - at, false)
    };
    let text = if secs >= 86_400 {
        format!("{}d {}h", secs / 86_400, (secs % 86_400) / 3600)
    } else if secs >= 3600 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}m", secs / 60)
    };
    if later {
        format!("in {text}")
    } else {
        format!("{text} ago")
    }
}

// ---- services --------------------------------------------------------------

fn services(
    env: &AgentEnv,
    session: &Session,
    name: Option<&str>,
    format: Format,
) -> (u8, String, String) {
    let (url, token) = match session_setup(env, session) {
        Ok(found) => found,
        Err((code, message)) => return fail(code, &message),
    };
    let session = match fetch_session(url, token) {
        Ok(session) => session,
        Err((code, message)) => return fail(code, &message),
    };
    if session.state != SessionState::Open {
        return fail(exit::USAGE, &closed_message(session.state));
    }
    let mut list = session.services;
    if let Some(name) = name {
        list.retain(|service| service.name == name);
        if list.is_empty() {
            return fail(
                exit::NOT_FOUND,
                &format!("{} is not a service in this session", clean_text(name, 64)),
            );
        }
    }
    let stdout = match format {
        Format::Json => json_line(&list),
        Format::Table => services_table(&list),
        Format::Tsv => services_tsv(&list),
        Format::None => String::new(),
    };
    (exit::OK, stdout, String::new())
}

fn methods_text(methods: &[String]) -> String {
    if methods.is_empty() {
        "*".into()
    } else {
        methods.join(",")
    }
}

pub(crate) fn permission_text(permission: Permission) -> String {
    match permission {
        Permission::Always => "always",
        Permission::Approval => "approval",
        Permission::Never => "never",
    }
    .to_string()
}

fn services_table(list: &[ServiceInfo]) -> String {
    let mut rows = vec![vec![
        "SERVICE".to_string(),
        "HOST".into(),
        "SCHEME".into(),
        "PERMISSION".into(),
    ]];
    for service in list {
        rows.push(vec![
            service.name.clone(),
            service.host.clone(),
            service.scheme.clone(),
            permission_text(service.permission),
        ]);
    }
    let mut out = grid(&rows);
    let mut tools = vec![vec![
        "SERVICE".to_string(),
        "TOOL".into(),
        "METHODS".into(),
        "PATH".into(),
        "PERMISSION".into(),
    ]];
    for service in list {
        for tool in &service.tools {
            tools.push(vec![
                service.name.clone(),
                tool.name.clone(),
                methods_text(&tool.methods),
                tool.path.clone(),
                permission_text(tool.permission),
            ]);
        }
    }
    if tools.len() > 1 {
        out.push('\n');
        out.push_str(&grid(&tools));
    }
    out
}

/// One line per service and per tool. A service line has `-` for the tool
/// columns.
fn services_tsv(list: &[ServiceInfo]) -> String {
    let mut rows = vec![
        [
            "service",
            "host",
            "scheme",
            "permission",
            "tool",
            "methods",
            "path",
            "tool_permission",
        ]
        .map(str::to_string)
        .to_vec(),
    ];
    for service in list {
        let base = [
            service.name.clone(),
            service.host.clone(),
            service.scheme.clone(),
            permission_text(service.permission),
        ];
        let mut line = base.to_vec();
        line.extend(["-", "-", "-", "-"].map(str::to_string));
        rows.push(line);
        for tool in &service.tools {
            let mut line = base.to_vec();
            line.extend([
                tool.name.clone(),
                methods_text(&tool.methods),
                tool.path.clone(),
                permission_text(tool.permission),
            ]);
            rows.push(line);
        }
    }
    tsv(&rows)
}

// ---- check -----------------------------------------------------------------

fn check(
    env: &AgentEnv,
    session: &Session,
    method: &str,
    url: &str,
    format: Format,
) -> (u8, String, String) {
    let (proxy, token) = match session_setup(env, session) {
        Ok(found) => found,
        Err((code, message)) => return fail(code, &message),
    };
    let body = match serde_json::to_vec(&CheckRequest {
        method: method.to_string(),
        url: url.to_string(),
    }) {
        Ok(body) => body,
        Err(_) => return fail(exit::ERROR, "cannot encode the check"),
    };
    let reply = match call(proxy, "POST", CHECK_ROUTE, Some(token), Some(&body)) {
        Ok(reply) => reply,
        Err(e) => return fail(exit::ERROR, e.message()),
    };
    if reply.status != 200 {
        let (code, message) = refused(&reply);
        return fail(code, &message);
    }
    let Ok(report) = serde_json::from_slice::<CheckReport>(&reply.body) else {
        return fail(exit::ERROR, "the proxy reply is not a check report");
    };
    let code = match report.outcome {
        Outcome::Allow | Outcome::Approval => exit::OK,
        Outcome::Deny if report.reason == "session_ended" => exit::USAGE,
        Outcome::Deny | Outcome::RateLimited => exit::DENIED,
    };
    let stdout = match format {
        Format::Json => json_line(&report),
        Format::Table => kv_table(&check_rows(&report)),
        Format::Tsv => kv_tsv(&check_rows(&report)),
        Format::None => String::new(),
    };
    (code, stdout, String::new())
}

fn check_rows(report: &CheckReport) -> Vec<(&'static str, String)> {
    let opt = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
    vec![
        ("outcome", report.outcome.as_str().to_string()),
        ("method", report.method.clone()),
        ("host", report.host.clone()),
        ("path", report.path.clone()),
        ("service", opt(&report.service)),
        ("step", report.step.to_string()),
        ("reason", report.reason.clone()),
        ("rule", opt(&report.rule)),
        ("rule_scope", opt(&report.rule_scope)),
        (
            "tools",
            if report.tools.is_empty() {
                "-".into()
            } else {
                report.tools.join(",")
            },
        ),
        (
            "permission",
            report.permission.map_or("-".into(), permission_text),
        ),
        (
            "retry_after",
            report.retry_after.map_or("-".into(), |s| s.to_string()),
        ),
        ("message", report.message.clone()),
    ]
}

// ---- secrets ---------------------------------------------------------------

/// `boopie secrets` output. Names and permissions only: a listing has no
/// field that could hold a value.
pub fn render_listing(listing: &Listing, format: Format) -> String {
    match format {
        Format::Json => json_line(listing),
        Format::Table => listing_table(listing),
        Format::Tsv => listing_tsv(listing),
        Format::None => String::new(),
    }
}

fn listing_table(listing: &Listing) -> String {
    let mut rows = vec![vec!["SECRET".to_string(), "PERMISSION".into()]];
    for secret in &listing.secrets {
        rows.push(vec![
            secret.name.clone(),
            permission_text(secret.permission),
        ]);
    }
    let mut out = grid(&rows);
    if !listing.bundles.is_empty() {
        let mut bundles = vec![vec![
            "BUNDLE".to_string(),
            "PERMISSION".into(),
            "VARIABLE".into(),
            "SECRET".into(),
        ]];
        for bundle in &listing.bundles {
            for member in &bundle.secrets {
                bundles.push(vec![
                    bundle.name.clone(),
                    permission_text(bundle.permission),
                    member.env.clone(),
                    member.secret.clone(),
                ]);
            }
        }
        out.push('\n');
        out.push_str(&grid(&bundles));
    }
    out
}

/// One line per secret, and one per bundle member. A secret line has `-`
/// for the bundle columns.
fn listing_tsv(listing: &Listing) -> String {
    let mut rows = vec![
        ["kind", "name", "permission", "variable", "secret"]
            .map(str::to_string)
            .to_vec(),
    ];
    for secret in &listing.secrets {
        rows.push(vec![
            "secret".into(),
            secret.name.clone(),
            permission_text(secret.permission),
            "-".into(),
            "-".into(),
        ]);
    }
    for bundle in &listing.bundles {
        for member in &bundle.secrets {
            rows.push(vec![
                "bundle".into(),
                bundle.name.clone(),
                permission_text(bundle.permission),
                member.env.clone(),
                member.secret.clone(),
            ]);
        }
    }
    tsv(&rows)
}

// ---- rendering -------------------------------------------------------------

pub(crate) fn json_line<T: Serialize>(value: &T) -> String {
    let mut json = serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".into());
    json.push('\n');
    // serde_json escapes C0 controls in strings. Keep the pretty printer's
    // newlines but escape the remaining display controls losslessly.
    let escape = |c| c != '\n' && is_display_control(c);
    if !json.contains(escape) {
        return json;
    }
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if escape(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Cells are cleaned of control characters so text from the proxy cannot
/// move the cursor or add a row.
fn cell(text: &str) -> String {
    let cleaned = clean_text(text, 200);
    if cleaned.is_empty() {
        "-".into()
    } else {
        cleaned
    }
}

pub(crate) fn grid(rows: &[Vec<String>]) -> String {
    let cleaned: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|c| cell(c)).collect())
        .collect();
    let columns = cleaned.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|i| {
            cleaned
                .iter()
                .filter_map(|row| row.get(i))
                .map(|c| c.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for row in &cleaned {
        let mut line = String::new();
        for (i, c) in row.iter().enumerate() {
            if i + 1 == row.len() {
                line.push_str(c);
            } else {
                line.push_str(c);
                line.push_str(&" ".repeat(widths[i] - c.chars().count() + 2));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

pub(crate) fn tsv(rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for row in rows {
        let line: Vec<String> = row.iter().map(|c| cell(c)).collect();
        out.push_str(&line.join("\t"));
        out.push('\n');
    }
    out
}

pub(crate) fn kv_table(rows: &[(&'static str, String)]) -> String {
    let grid_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|(key, value)| vec![key.to_ascii_uppercase().replace('_', " "), value.clone()])
        .collect();
    grid(&grid_rows)
}

/// A header line of keys, then one line of values.
pub(crate) fn kv_tsv(rows: &[(&'static str, String)]) -> String {
    let keys = rows.iter().map(|(k, _)| (*k).to_string()).collect();
    let values = rows.iter().map(|(_, v)| v.clone()).collect();
    tsv(&[keys, values])
}

#[cfg(test)]
mod tests;
