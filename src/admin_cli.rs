//! `boopie admin`: the console's operator commands from a terminal.
//!
//! Commands use the operator socket (`admin_api`), so the CLI
//! works only for root and the user the console runs as, on the console's
//! host. Every change goes through the same console methods, checks and
//! audit lines as the admin page.
//!
//! Output is `-o/--output json|table|tsv|none`, as for the agent commands.
//! Exit codes: 0 ok, 1 error (no console, or it could not save), 2 usage or
//! a request the console refused, 3 not found, 5 not allowed on the socket.

use std::io::{IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::admin_api::{
    ApprovalCode, ApprovalInfo, Created, ErrorKind, GrantInfo, MAX_REPLY, Reply, Request,
    SOCKET_VAR, SecretAction, SecretChange, SessionInfo, SwitchAction, SwitchStatus, WindowInfo,
};
use crate::agent_cli::{
    Format, Ran, exit, grid, json_line, kv_table, kv_tsv, permission_text, tsv,
};
use crate::console::ReloadReport;
use crate::permission::Permission;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A reload reads every credential file, so it may take a moment.
const REPLY_TIMEOUT: Duration = Duration::from_secs(60);

pub const USAGE: &str = "\
usage: boopie admin [--socket PATH] [-o FORMAT] <command>

  secret set|rotate NAME [--scope ALIAS]  read the exact value from a pipe (not a TTY)
  secret delete NAME [--scope ALIAS]
  kill-switch on|off|status         pause releases and end sessions, resume, or inspect
  sessions list
  sessions get ID
  sessions create [--hours N] LABEL VAULT SERVICE...
  sessions extend ID HOURS          end time HOURS (1-2160) from now
  sessions end ID
  services add ID SERVICE...
  services remove ID SERVICE...
  grants list ID
  grants set ID SERVICE[/TOOL] always|approval|never
  grants revoke ID SERVICE[/TOOL]
  approvals list
  approvals approve ID [--minutes N | --remember]
  approvals break-glass ID          approve once with a code from the terminal
  approvals deny ID
  windows list
  windows revoke SESSION SERVICE[/TOOL]
  reload                            read the trust config again

The socket is --socket or BOOPIE_ADMIN_SOCKET. Only root and the user the
console runs as may use it. sessions create prints the new session token
once and rejects -o none. approvals approve --minutes N also sends calls from that
session to that service and tool for N minutes (1-120); --remember adds a
session grant of always for them.

exit codes: 0 ok, 1 error, 2 usage or refused, 3 not found, 5 not allowed.
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub socket: Option<String>,
    pub format: Option<Format>,
    pub request: Request,
}

/// Parse the words after `admin`. Options may come anywhere.
pub fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let result = parse_command(args);
    if args.iter().any(|arg| arg == "secret") {
        return result.map_err(|_| "invalid secret command; supply values on stdin only".into());
    }
    if args.iter().any(|arg| arg == "break-glass") {
        return result.map_err(|_| {
            "expected approvals break-glass ID; enter the code only at the prompt".into()
        });
    }
    result
}

fn parse_command(args: &[String]) -> Result<Parsed, String> {
    let mut scope = None;
    let mut socket = None;
    let mut format = None;
    let mut hours = None;
    let mut minutes = None;
    let mut remember = false;
    let mut words = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (arg, None),
        };
        let takes_value = matches!(
            name,
            "--socket" | "-o" | "--output" | "--hours" | "--minutes" | "--scope"
        );
        let value = if takes_value {
            match inline {
                Some(value) => Some(value.to_string()),
                None => {
                    i += 1;
                    Some(
                        args.get(i)
                            .ok_or_else(|| format!("{name} needs a value"))?
                            .clone(),
                    )
                }
            }
        } else {
            None
        };
        match (name, value) {
            ("--scope", Some(value)) => set_once(&mut scope, value, "--scope")?,
            ("--socket", Some(value)) => set_once(&mut socket, value, "--socket")?,
            ("-o" | "--output", Some(value)) => {
                let parsed = Format::parse(&value).ok_or_else(|| {
                    format!("--output must be json, table, tsv, or none, not {value}")
                })?;
                set_once(&mut format, parsed, "--output")?;
            }
            ("--hours", Some(value)) => {
                set_once(&mut hours, number(&value, "--hours")?, "--hours")?
            }
            ("--minutes", Some(value)) => {
                set_once(&mut minutes, number(&value, "--minutes")?, "--minutes")?;
            }
            ("--remember", None) if inline.is_none() => remember = true,
            _ if arg.starts_with('-') && arg.len() > 1 => {
                return Err(format!("unknown option {arg}"));
            }
            _ => words.push(arg.to_string()),
        }
        i += 1;
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let request = match words.as_slice() {
        ["secret", action, name]
            if crate::identities::valid_env_name(name)
                && scope.as_deref().is_none_or(crate::identities::valid_scope) =>
        {
            Request::SecretChange {
                change: SecretChange {
                    action: match *action {
                        "set" => SecretAction::Set,
                        "rotate" => SecretAction::Rotate,
                        "delete" => SecretAction::Delete,
                        _ => return Err("unknown secret action".into()),
                    },
                    scope: scope.take(),
                    name: name.to_string(),
                    value: Zeroizing::default(),
                },
            }
        }
        ["kill-switch", action] => Request::KillSwitch {
            action: match *action {
                "on" => SwitchAction::On,
                "off" => SwitchAction::Off,
                "status" => SwitchAction::Status,
                _ => return Err("kill-switch needs on, off or status".into()),
            },
        },
        ["sessions", "list"] => Request::SessionsList,
        ["sessions", "get", id] => Request::SessionGet { id: id.to_string() },
        ["sessions", "create", label, vault, services @ ..] if !services.is_empty() => {
            if format == Some(Format::None) {
                return Err(
                    "sessions create must print the token; choose json, table or tsv".into(),
                );
            }
            Request::SessionCreate {
                label: label.to_string(),
                vault: vault.to_string(),
                services: owned(services),
                hours: hours.unwrap_or(24),
            }
        }
        ["sessions", "extend", id, h] => Request::SessionExtend {
            id: id.to_string(),
            hours: number(h, "HOURS")?,
        },
        ["sessions", "end", id] => Request::SessionEnd { id: id.to_string() },
        ["services", "add", id, services @ ..] if !services.is_empty() => Request::ServicesAdd {
            id: id.to_string(),
            services: owned(services),
        },
        ["services", "remove", id, services @ ..] if !services.is_empty() => {
            Request::ServicesRemove {
                id: id.to_string(),
                services: owned(services),
            }
        }
        ["grants", "list", id] => Request::GrantsList { id: id.to_string() },
        ["grants", "set", id, target, permission] => Request::GrantSet {
            id: id.to_string(),
            target: target.to_string(),
            permission: parse_permission(permission)?,
        },
        ["grants", "revoke", id, target] => Request::GrantRevoke {
            id: id.to_string(),
            target: target.to_string(),
        },
        ["approvals", "list"] => Request::ApprovalsList,
        ["approvals", "approve", id] => {
            if minutes.is_some() && remember {
                return Err("give --minutes or --remember, not both".into());
            }
            Request::ApprovalApprove {
                id: id.to_string(),
                minutes: minutes.map(|m| u32::try_from(m).unwrap_or(u32::MAX)),
                remember,
            }
        }
        ["approvals", "break-glass", id] if crate::console::sessions::valid_id(id) => {
            Request::ApprovalBreakGlass {
                id: id.to_string(),
                code: ApprovalCode::default(),
            }
        }
        ["approvals", "deny", id] => Request::ApprovalDeny { id: id.to_string() },
        ["windows", "list"] => Request::WindowsList,
        ["windows", "revoke", session, target] => Request::WindowRevoke {
            session: session.to_string(),
            target: target.to_string(),
        },
        ["reload"] => Request::Reload,
        [] => return Err("name a command".into()),
        _ => {
            return Err(format!(
                "unknown or incomplete command: {}",
                words.join(" ")
            ));
        }
    };
    if scope.is_some() {
        return Err("--scope is for secret changes".into());
    }
    if hours.is_some() && !matches!(request, Request::SessionCreate { .. }) {
        return Err("--hours is for sessions create".into());
    }
    if (minutes.is_some() || remember) && !matches!(request, Request::ApprovalApprove { .. }) {
        return Err("--minutes and --remember are for approvals approve".into());
    }
    Ok(Parsed {
        socket,
        format,
        request,
    })
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("give {name} once"));
    }
    *slot = Some(value);
    Ok(())
}

fn number(text: &str, name: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|_| format!("{name} must be a whole number, not {text}"))
}

fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_string()).collect()
}

fn parse_permission(text: &str) -> Result<Permission, String> {
    match text {
        "always" => Ok(Permission::Always),
        "approval" => Ok(Permission::Approval),
        "never" => Ok(Permission::Never),
        _ => Err(format!(
            "a permission is always, approval, or never, not {text}"
        )),
    }
}

/// The socket path: `--socket`, else `BOOPIE_ADMIN_SOCKET`.
pub fn socket_path(parsed: &Parsed) -> Result<String, String> {
    if let Some(path) = &parsed.socket {
        return Ok(path.clone());
    }
    match std::env::var(SOCKET_VAR) {
        Ok(path) if !path.is_empty() => Ok(path),
        _ => Err(format!("set {SOCKET_VAR} or pass --socket")),
    }
}

/// Send one request and read the reply.
pub fn call(socket: &Path, request: &Request) -> Result<Reply, String> {
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("cannot reach the console's admin socket ({})", e.kind()))?;
    let _ = stream.set_write_timeout(Some(CONNECT_TIMEOUT));
    let timeout = if matches!(request, Request::SecretChange { .. }) {
        Duration::from_secs(260) // approval plus three bounded store operations
    } else {
        REPLY_TIMEOUT
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let mut line =
        Zeroizing::new(serde_json::to_vec(request).map_err(|_| "cannot encode the request")?);
    line.push(b'\n');
    stream
        .write_all(&line)
        .map_err(|e| format!("cannot send the request ({})", e.kind()))?;
    drop(line);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut buf = Vec::new();
    stream
        .take(MAX_REPLY as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read the reply ({})", e.kind()))?;
    if buf.len() > MAX_REPLY {
        return Err("the reply is too long".into());
    }
    serde_json::from_slice(&buf).map_err(|_| "the console's reply cannot be read".to_string())
}

fn read_value(input: impl Read) -> Result<Zeroizing<String>, &'static str> {
    let mut value = Zeroizing::new(String::with_capacity(4097));
    input
        .take(4097)
        .read_to_string(&mut value)
        .map_err(|_| "cannot read secret from stdin")?;
    if !crate::bws::acceptable(&value) {
        return Err("provide 1-4096 UTF-8 bytes without NUL on stdin");
    }
    Ok(value)
}

/// Ask the console and render the answer.
pub fn run(socket: &Path, request: &Request, format: Format) -> Ran {
    if let Request::SecretChange { change } = request {
        let mut change = change.clone();
        if change.action != SecretAction::Delete {
            let stdin = std::io::stdin();
            if stdin.is_terminal() {
                return fail(
                    exit::USAGE,
                    "pipe the secret to stdin; refusing terminal input",
                );
            }
            change.value = match read_value(stdin.lock()) {
                Ok(value) => value,
                Err(msg) => return fail(exit::USAGE, msg),
            };
        }
        return match call(socket, &Request::SecretChange { change }) {
            Ok(reply) => render(request, &reply, format),
            Err(_) => fail(
                exit::ERROR,
                "secret change unconfirmed; check the store before retrying",
            ),
        };
    }
    if let Request::ApprovalBreakGlass { id, .. } = request {
        return break_glass(socket, id, format, rpassword::prompt_password);
    }
    send(socket, request, format)
}

pub(crate) fn break_glass(
    socket: &Path,
    id: &str,
    format: Format,
    prompt: impl FnOnce(String) -> std::io::Result<String>,
) -> Ran {
    let list = Request::ApprovalsList;
    let reply = match call(socket, &list) {
        Ok(reply) if reply.ok => reply,
        Ok(reply) => return render(&list, &reply, format),
        Err(message) => return fail(exit::ERROR, &message),
    };
    let Some(approvals) = reply
        .result
        .and_then(|v| serde_json::from_value::<Vec<ApprovalInfo>>(v).ok())
    else {
        return fail(exit::ERROR, "cannot read the approval list");
    };
    let Some(view) = approvals
        .iter()
        .find(|a| a.id == id && a.state == "waiting")
    else {
        return fail(exit::NOT_FOUND, "no such waiting approval");
    };
    if !view.offers.iter().any(|offer| offer == "break-glass") {
        return fail(exit::USAGE, "break-glass is not offered for this approval");
    }
    // Do not truncate the path or let untrusted display text control the tty.
    let mut summary = String::new();
    for (key, value) in approval_fields(view) {
        summary.push_str(&format!("{key}: {}\n", value.escape_default()));
    }
    summary.push_str("Approve once? Enter the 8-digit TOTP code: ");
    let Ok(input) = prompt(summary) else {
        return fail(exit::ERROR, "cannot read a code from the terminal");
    };
    let code = ApprovalCode(zeroize::Zeroizing::new(input));
    if code.0.len() != 8 || !code.0.bytes().all(|b| b.is_ascii_digit()) {
        return fail(exit::USAGE, "expected an 8-digit code");
    }
    let request = Request::ApprovalBreakGlass {
        id: id.to_string(),
        code,
    };
    send(socket, &request, format)
}

fn send(socket: &Path, request: &Request, format: Format) -> Ran {
    match call(socket, request) {
        Ok(reply) => render(request, &reply, format),
        Err(message) => fail(exit::ERROR, &message),
    }
}

/// Render a reply. Split from [`run`] so it can be tested without a socket.
pub fn render(request: &Request, reply: &Reply, format: Format) -> Ran {
    let secret = matches!(request, Request::SecretChange { .. });
    if !reply.ok {
        let message = if secret {
            if reply.error == Some(ErrorKind::Failed) {
                "secret change unconfirmed; check the store before retrying"
            } else {
                "secret change refused"
            }
        } else {
            reply.message.as_deref().unwrap_or("the console refused")
        };
        let code = match reply.error {
            Some(ErrorKind::BadRequest) => exit::USAGE,
            Some(ErrorKind::NotFound) => exit::NOT_FOUND,
            Some(ErrorKind::Refused) => exit::DENIED,
            Some(ErrorKind::Failed) | None => exit::ERROR,
        };
        return fail(code, message);
    }
    let Some(result) = reply.result.as_ref().filter(|_| !secret) else {
        let stdout = match format {
            Format::Json => "{}\n".to_string(),
            Format::Table | Format::Tsv => "ok\n".to_string(),
            Format::None => String::new(),
        };
        return done(stdout, String::new());
    };
    if format == Format::Json {
        let stderr = if matches!(request, Request::SessionCreate { .. }) {
            "boopie: the token is shown once. Store it where the agent runs.\n".to_string()
        } else {
            String::new()
        };
        return done(json_line(result), stderr);
    }
    if format == Format::None {
        return done(String::new(), String::new());
    }
    let tsv_out = format == Format::Tsv;
    let rendered = match request {
        Request::KillSwitch { .. } => decode::<SwitchStatus>(result).map(|status| {
            let fields = [
                ("paused", status.paused.to_string()),
                ("revision", status.revision.to_string()),
                ("scope", status.scope().to_string()),
            ];
            (
                if tsv_out {
                    kv_tsv(&fields)
                } else {
                    kv_table(&fields)
                },
                String::new(),
            )
        }),
        Request::SessionsList => decode::<Vec<SessionInfo>>(result).map(|list| {
            let rows = session_rows(&list);
            (
                if tsv_out { tsv(&rows) } else { grid(&rows) },
                String::new(),
            )
        }),
        Request::SessionCreate { .. } => decode::<Created>(result).map(|created| {
            let mut fields = session_fields(&created.session);
            fields.push(("token", created.token.clone()));
            (
                if tsv_out {
                    kv_tsv(&fields)
                } else {
                    kv_table(&fields)
                },
                "boopie: the token is shown once. Store it where the agent runs.\n".to_string(),
            )
        }),
        Request::SessionGet { .. }
        | Request::SessionExtend { .. }
        | Request::SessionEnd { .. }
        | Request::ServicesAdd { .. }
        | Request::ServicesRemove { .. }
        | Request::GrantSet { .. }
        | Request::GrantRevoke { .. } => decode::<SessionInfo>(result).map(|session| {
            let fields = session_fields(&session);
            let mut out = if tsv_out {
                kv_tsv(&fields)
            } else {
                kv_table(&fields)
            };
            if !tsv_out && !session.grants.is_empty() {
                out.push('\n');
                out.push_str(&grid(&grant_rows(&session.grants)));
            }
            (out, String::new())
        }),
        Request::GrantsList { .. } => decode::<Vec<GrantInfo>>(result).map(|grants| {
            let rows = grant_rows(&grants);
            (
                if tsv_out { tsv(&rows) } else { grid(&rows) },
                String::new(),
            )
        }),
        Request::ApprovalsList => decode::<Vec<ApprovalInfo>>(result).map(|list| {
            let rows = approval_rows(&list);
            (
                if tsv_out { tsv(&rows) } else { grid(&rows) },
                String::new(),
            )
        }),
        Request::ApprovalApprove { .. }
        | Request::ApprovalBreakGlass { .. }
        | Request::ApprovalDeny { .. } => decode::<ApprovalInfo>(result).map(|approval| {
            let fields = approval_fields(&approval);
            (
                if tsv_out {
                    kv_tsv(&fields)
                } else {
                    kv_table(&fields)
                },
                String::new(),
            )
        }),
        Request::WindowsList => decode::<Vec<WindowInfo>>(result).map(|list| {
            let rows = window_rows(&list);
            (
                if tsv_out { tsv(&rows) } else { grid(&rows) },
                String::new(),
            )
        }),
        Request::WindowRevoke { .. } | Request::SecretChange { .. } => {
            Ok(("ok\n".to_string(), String::new()))
        }
        Request::Reload => decode::<ReloadReport>(result).map(|report| {
            let fields = vec![
                ("vaults", list_text(&report.vaults)),
                ("services", report.services.to_string()),
                (
                    "sessions_changed",
                    report.sessions_changed.len().to_string(),
                ),
                ("windows_closed", report.windows_closed.to_string()),
            ];
            let mut out = if tsv_out {
                kv_tsv(&fields)
            } else {
                kv_table(&fields)
            };
            if !tsv_out && !report.sessions_changed.is_empty() {
                let mut rows = vec![vec![
                    "SESSION".to_string(),
                    "LABEL".into(),
                    "REMOVED SERVICES".into(),
                    "REMOVED GRANTS".into(),
                    "LIMITED GRANTS".into(),
                ]];
                for change in &report.sessions_changed {
                    rows.push(vec![
                        change.id.clone(),
                        change.label.clone(),
                        list_text(&change.removed_services),
                        list_text(&change.removed_grants),
                        list_text(&change.limited_grants),
                    ]);
                }
                out.push('\n');
                out.push_str(&grid(&rows));
            }
            (out, String::new())
        }),
    };
    match rendered {
        Ok((stdout, stderr)) => done(stdout, stderr),
        Err(message) => fail(exit::ERROR, &message),
    }
}

fn decode<T: DeserializeOwned>(value: &serde_json::Value) -> Result<T, String> {
    serde_json::from_value(value.clone())
        .map_err(|_| "the console's reply is not the expected shape".to_string())
}

fn done(stdout: String, stderr: String) -> Ran {
    Ran {
        code: exit::OK,
        stdout,
        stderr,
    }
}

fn fail(code: u8, message: &str) -> Ran {
    Ran {
        code,
        stdout: String::new(),
        stderr: format!("boopie: {message}\n"),
    }
}

fn list_text(items: &[String]) -> String {
    if items.is_empty() {
        "-".into()
    } else {
        items.join(",")
    }
}

fn target_text(service: &str, tool: Option<&str>) -> String {
    match tool {
        Some(tool) => format!("{service}/{tool}"),
        None => service.to_string(),
    }
}

fn session_fields(session: &SessionInfo) -> Vec<(&'static str, String)> {
    vec![
        ("id", session.id.clone()),
        ("label", session.label.clone()),
        ("state", session.state.as_str().to_string()),
        ("vault", session.vault.clone()),
        ("services", list_text(&session.services)),
        ("ends", session.ends.clone()),
        ("started_by", session.started_by.clone()),
        ("grants", session.grants.len().to_string()),
        (
            "stale_grants",
            list_text(
                &session
                    .grants
                    .iter()
                    .filter(|g| g.stale)
                    .map(|g| target_text(&g.service, g.tool.as_deref()))
                    .collect::<Vec<_>>(),
            ),
        ),
    ]
}

fn session_rows(list: &[SessionInfo]) -> Vec<Vec<String>> {
    let mut rows = vec![
        [
            "ID",
            "LABEL",
            "STATE",
            "VAULT",
            "SERVICES",
            "ENDS",
            "STARTED BY",
        ]
        .map(str::to_string)
        .to_vec(),
    ];
    for session in list {
        rows.push(vec![
            session.id.clone(),
            session.label.clone(),
            session.state.as_str().to_string(),
            session.vault.clone(),
            list_text(&session.services),
            session.ends.clone(),
            session.started_by.clone(),
        ]);
    }
    rows
}

fn grant_rows(grants: &[GrantInfo]) -> Vec<Vec<String>> {
    let mut rows = vec![
        ["SERVICE", "TOOL", "PERMISSION", "SCOPE"]
            .map(str::to_string)
            .to_vec(),
    ];
    for grant in grants {
        rows.push(vec![
            grant.service.clone(),
            grant.tool.clone().unwrap_or_else(|| "-".into()),
            permission_text(grant.permission),
            if grant.stale {
                "stale: limits every call to this service"
            } else {
                "current"
            }
            .into(),
        ]);
    }
    rows
}

fn approval_fields(approval: &ApprovalInfo) -> Vec<(&'static str, String)> {
    vec![
        ("id", approval.id.clone()),
        ("state", approval.state.clone()),
        ("mode", approval.mode.clone().unwrap_or_else(|| "-".into())),
        ("session", approval.session.clone()),
        ("session_label", approval.session_label.clone()),
        (
            "target",
            target_text(&approval.service, approval.tool.as_deref()),
        ),
        ("method", approval.method.clone()),
        ("host", approval.host.clone()),
        ("path", approval.path.clone()),
        ("query", approval.query.clone()),
        ("body_len", approval.body_len.to_string()),
        ("body_sha256", approval.body_sha256.clone()),
        ("secs_left", approval.secs_left.to_string()),
        ("by", approval.by.clone()),
        ("offers", list_text(&approval.offers)),
    ]
}

fn approval_rows(list: &[ApprovalInfo]) -> Vec<Vec<String>> {
    let mut rows = vec![
        [
            "ID", "STATE", "SESSION", "TARGET", "METHOD", "HOST", "PATH", "LEFT", "OFFERS", "BY",
        ]
        .map(str::to_string)
        .to_vec(),
    ];
    for approval in list {
        rows.push(vec![
            approval.id.clone(),
            approval.state.clone(),
            approval.session_label.clone(),
            target_text(&approval.service, approval.tool.as_deref()),
            approval.method.clone(),
            approval.host.clone(),
            approval.path.clone(),
            format!("{}s", approval.secs_left),
            list_text(&approval.offers),
            approval.by.clone(),
        ]);
    }
    rows
}

fn window_rows(list: &[WindowInfo]) -> Vec<Vec<String>> {
    let mut rows = vec![
        ["SESSION", "LABEL", "TARGET", "UNTIL", "BY"]
            .map(str::to_string)
            .to_vec(),
    ];
    for window in list {
        rows.push(vec![
            window.session.clone(),
            window.session_label.clone(),
            target_text(&window.service, window.tool.as_deref()),
            window.until.clone(),
            window.by.clone(),
        ]);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_string).collect()
    }

    #[test]
    fn commands_parse_to_one_request_each() {
        let parsed = parse_args(&words(
            "--socket /run/example/admin.sock sessions create --hours 4 agent agents example-api -o json",
        ))
        .expect("parse");
        assert_eq!(parsed.socket.as_deref(), Some("/run/example/admin.sock"));
        assert_eq!(parsed.format, Some(Format::Json));
        assert_eq!(
            parsed.request,
            Request::SessionCreate {
                label: "agent".into(),
                vault: "agents".into(),
                services: vec!["example-api".into()],
                hours: 4,
            }
        );
        let id = "a".repeat(32);
        for (line, want) in [
            ("sessions list".to_string(), Request::SessionsList),
            (
                format!("sessions extend {id} 48"),
                Request::SessionExtend {
                    id: id.clone(),
                    hours: 48,
                },
            ),
            (
                format!("services remove {id} one two"),
                Request::ServicesRemove {
                    id: id.clone(),
                    services: vec!["one".into(), "two".into()],
                },
            ),
            (
                format!("grants set {id} example-api/read never"),
                Request::GrantSet {
                    id: id.clone(),
                    target: "example-api/read".into(),
                    permission: Permission::Never,
                },
            ),
            (
                format!("approvals approve {id} --minutes=30"),
                Request::ApprovalApprove {
                    id: id.clone(),
                    minutes: Some(30),
                    remember: false,
                },
            ),
            (
                format!("approvals approve {id} --remember"),
                Request::ApprovalApprove {
                    id: id.clone(),
                    minutes: None,
                    remember: true,
                },
            ),
            (
                format!("windows revoke {id} example-api"),
                Request::WindowRevoke {
                    session: id.clone(),
                    target: "example-api".into(),
                },
            ),
            ("reload".to_string(), Request::Reload),
        ] {
            assert_eq!(
                parse_args(&words(&line)).expect(&line).request,
                want,
                "{line}"
            );
        }
    }

    #[test]
    fn secret_change_values_only_come_from_bounded_stdin_and_never_from_replies() {
        let sentinel = "sentinel-untrusted-input";
        for line in [
            format!("secret set KEY {sentinel}"),
            format!("secret rotate KEY --value={sentinel}"),
            "secret set BAD-NAME".into(),
            "secret delete KEY --scope=bad/alias".into(),
            "secret set KEY --scope one --scope two".into(),
            "sessions list --scope one".into(),
        ] {
            assert!(
                !parse_args(&words(&line))
                    .expect_err("refuse")
                    .contains(sentinel)
            );
        }
        for value in [vec![], vec![0], vec![0xff], vec![b'a'; 4097]] {
            assert!(read_value(&value[..]).is_err());
        }
        assert_eq!(&**read_value(&b"a b\n"[..]).expect("exact"), "a b\n");
        let req = parse_args(&words("secret set KEY --scope build"))
            .expect("parse")
            .request;
        for reply in [
            Reply::ok(sentinel),
            Reply::error(ErrorKind::Failed, sentinel),
        ] {
            let ran = render(&req, &reply, Format::Json);
            assert!(!ran.stdout.contains(sentinel) && !ran.stderr.contains(sentinel));
        }
    }

    #[test]
    fn break_glass_does_not_accept_or_echo_codes_or_offer_standing_access() {
        let line = format!("approvals break-glass {}", "a".repeat(32));
        let parsed = parse_args(&words(&line)).expect("break-glass");
        assert!(matches!(parsed.request, Request::ApprovalBreakGlass { .. }));
        for extra in ["--minutes 1", "--remember", "--code=12345678", "12345678"] {
            let err = parse_args(&words(&format!("{line} {extra}"))).expect_err("refuse");
            assert!(!err.contains("12345678"));
        }
    }

    #[test]
    fn bad_commands_are_usage_errors() {
        let id = "a".repeat(32);
        for line in [
            String::new(),
            "sessions".to_string(),
            "sessions create agent agents".to_string(),
            "sessions create agent agents api -o none".to_string(),
            "--output=none sessions create agent agents api".to_string(),
            format!("sessions extend {id} soon"),
            format!("grants set {id} example-api sometimes"),
            format!("approvals approve {id} --minutes 5 --remember"),
            format!("approvals deny {id} --minutes 5"),
            "sessions list --hours 3".to_string(),
            "sessions list --force".to_string(),
            "sessions list -o yaml".to_string(),
            "sessions list -o json -o table".to_string(),
        ] {
            let args: Vec<String> = if line.is_empty() {
                Vec::new()
            } else {
                words(&line)
            };
            assert!(parse_args(&args).is_err(), "{line}");
        }
    }

    #[test]
    fn reply_errors_map_to_exit_codes() {
        for (kind, code) in [
            (ErrorKind::BadRequest, exit::USAGE),
            (ErrorKind::NotFound, exit::NOT_FOUND),
            (ErrorKind::Refused, exit::DENIED),
            (ErrorKind::Failed, exit::ERROR),
        ] {
            let ran = render(
                &Request::SessionsList,
                &Reply::error(kind, "no"),
                Format::Table,
            );
            assert_eq!(ran.code, code);
            assert!(ran.stdout.is_empty());
            assert_eq!(ran.stderr, "boopie: no\n");
        }
    }
}
