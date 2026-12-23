//! The operator socket that `boopie admin` talks to.
//!
//! The console binds `BOOPIE_ADMIN_SOCKET` itself, mode 0600, in a directory
//! that it owns and that no one else can open (mode 0700). Each connection's
//! peer is read from the kernel (`SO_PEERCRED`): only root and the user the
//! console runs as are served. That is the same set of users who can read
//! `STATE_DIRECTORY` and `CREDENTIALS_DIRECTORY` already, so the socket adds
//! no one. The login gate's user, which can reach the admin page's socket,
//! cannot open this one, and if it could, it would be refused here.
//!
//! The wire format is [`crate::admin_api`]: one JSON line in, one JSON line
//! out. A change is made by the same [`Console`] method the admin page uses,
//! with the same checks and the same audit line; `by` is `uid:<n>`.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use super::break_glass::Check;
use super::policy::Target;
use super::sessions::valid_id;
use super::{ApprovalState, ApprovalView, ApproveMode, Console, OpError, SessionView, WindowView};
use crate::admin_api::{
    ApprovalInfo, Created, ErrorKind, MAX_REQUEST, Reply, Request, SOCKET_VAR, SessionInfo,
    WindowInfo,
};
use crate::agent_api::SessionState;
use crate::secrets::valid_name;
use crate::util::rfc3339;

const READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 8;

/// Bind the operator socket at `path`. Its directory must belong to this
/// user and be closed to everyone else, so no one can reach the socket, or
/// put another in its place, before the mode is set.
pub fn bind(path: &str) -> Result<std::os::unix::net::UnixListener, String> {
    let parent = Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("{SOCKET_VAR}: has no directory"))?;
    let meta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("{SOCKET_VAR}: cannot use the directory ({})", e.kind()))?;
    if meta.is_dir() && meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!(
            "{SOCKET_VAR}: the directory must belong to the user boopie runs as"
        ));
    }
    if meta.is_dir() && meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{SOCKET_VAR}: the directory must be mode 0700 (it is {:o})",
            meta.permissions().mode() & 0o777
        ));
    }
    let listener = crate::socket::bind_socket_for(SOCKET_VAR, SOCKET_VAR, path, 0o600)?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("{SOCKET_VAR}: cannot use the socket ({})", e.kind()))?;
    Ok(listener)
}

/// Serve the operator socket until the listener fails.
pub async fn serve(console: Arc<Console>, listener: UnixListener) {
    let me = rustix::process::geteuid().as_raw();
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let console = Arc::clone(&console);
        tokio::spawn(async move {
            let _permit = permit;
            handle(console, stream, me).await;
        });
    }
}

/// Root, and the user the console runs as.
pub(crate) fn allowed(uid: u32, me: u32) -> bool {
    uid == 0 || uid == me
}

async fn handle(console: Arc<Console>, stream: UnixStream, me: u32) {
    let Ok(uid) = stream.peer_cred().map(|cred| cred.uid()) else {
        return;
    };
    let (read, mut write) = stream.into_split();
    let reply = if allowed(uid, me) {
        match tokio::time::timeout(READ_TIMEOUT, read_line(read)).await {
            Ok(Ok(line)) => match serde_json::from_slice::<Request>(&line) {
                Ok(request) => {
                    drop(line);
                    dispatch(&console, request, &format!("uid:{uid}")).await
                }
                Err(_) => {
                    // Identify a malformed change without retaining the payload
                    // or forwarding the parser's diagnostics into audit.
                    #[derive(serde::Deserialize)]
                    struct Envelope {
                        op: String,
                    }
                    if serde_json::from_slice::<Envelope>(&line)
                        .is_ok_and(|e| e.op == "secret_change")
                    {
                        console.audit_secret_refusal(
                            &format!("uid:{uid}"),
                            None,
                            "invalid_payload",
                        );
                    }
                    Reply::error(ErrorKind::BadRequest, "not a request this console knows")
                }
            },
            Ok(Err(message)) => Reply::error(ErrorKind::BadRequest, message),
            Err(_) => Reply::error(ErrorKind::BadRequest, "the request did not arrive in time"),
        }
    } else {
        console.audit_throttled(
            "admin_refused",
            &format!("admin\t{uid}"),
            json!({"uid": uid}),
        );
        Reply::error(
            ErrorKind::Refused,
            "only root and the user boopie runs as may use this socket",
        )
    };
    let Ok(mut line) = serde_json::to_vec(&reply) else {
        return;
    };
    line.push(b'\n');
    let _ = tokio::time::timeout(READ_TIMEOUT, write.write_all(&line)).await;
    let _ = write.shutdown().await;
}

async fn read_line(
    read: tokio::net::unix::OwnedReadHalf,
) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {
    let mut reader = BufReader::new(read).take((MAX_REQUEST + 1) as u64);
    let mut line = zeroize::Zeroizing::new(Vec::new());
    reader
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| "cannot read the request")?;
    if line.len() > MAX_REQUEST {
        return Err("the request is too long");
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    Ok(line)
}

/// One request, answered from the console. Exposed for tests.
pub(crate) async fn dispatch(console: &Arc<Console>, request: Request, by: &str) -> Reply {
    if let Request::SecretChange { change } = request {
        return match console.change_secret(change, by).await {
            Ok(()) => Reply::done(),
            Err(err) => op_error(&err),
        };
    }
    if let Request::KillSwitch { action } = request {
        return match console.kill_switch(action, None, by).await {
            Ok(status) => Reply::ok(status),
            Err(err) => op_error(&err),
        };
    }
    // A reload reads files; keep it off the runtime's threads.
    let console = console.clone();
    let by = by.to_owned();
    tokio::task::spawn_blocking(move || dispatch_sync(&console, request, &by))
        .await
        .unwrap_or_else(|_| Reply::error(ErrorKind::Failed, "the request failed"))
}

fn dispatch_sync(console: &Console, request: Request, by: &str) -> Reply {
    match request {
        Request::KillSwitch { .. } | Request::SecretChange { .. } => {
            unreachable!("dispatched asynchronously")
        }
        Request::SessionsList => {
            let (open, closed) = console.sessions();
            let all: Vec<SessionInfo> = open.iter().chain(&closed).map(session_info).collect();
            Reply::ok(all)
        }
        Request::SessionGet { id } => match known_session(console, &id) {
            Ok(view) => Reply::ok(session_info(&view)),
            Err(reply) => reply,
        },
        Request::SessionCreate {
            label,
            vault,
            services,
            hours,
        } => {
            let label = crate::util::clean_text(&label, 80);
            if !(1..=2160).contains(&hours) {
                return Reply::error(ErrorKind::BadRequest, "hours must be 1 to 2160");
            }
            match console.create_session_with_token(&label, by, &vault, &services, hours) {
                Ok((id, token)) => match console.session(&id) {
                    Some(view) if view.open => Reply::ok(Created {
                        session: session_info(&view),
                        token: token.to_string(),
                    }),
                    _ => Reply::error(ErrorKind::Failed, "the new session is gone"),
                },
                Err(err) => op_error(&err),
            }
        }
        Request::SessionExtend { id, hours } => {
            changed(console, &id, |c| c.set_hours(&id, by, hours))
        }
        Request::SessionEnd { id } => changed(console, &id, |c| c.stop_session(&id, by)),
        Request::ServicesAdd { id, services } => {
            changed(console, &id, |c| c.add_services(&id, by, &services))
        }
        Request::ServicesRemove { id, services } => {
            changed(console, &id, |c| c.remove_services(&id, by, &services))
        }
        Request::GrantsList { id } => match known_session(console, &id) {
            Ok(view) => Reply::ok(view.grants),
            Err(reply) => reply,
        },
        Request::GrantSet {
            id,
            target,
            permission,
        } => {
            if console.break_glass.is_some() && permission == super::Permission::Always {
                return Reply::error(
                    ErrorKind::BadRequest,
                    "standing allow grants disabled during break-glass mode",
                );
            }
            let Some(target) = parse_target(&target) else {
                return Reply::error(ErrorKind::BadRequest, "a target is SERVICE or SERVICE/TOOL");
            };
            changed(console, &id, |c| {
                c.grant(&id, by, &target.service, target.tool.clone(), permission)
            })
        }
        Request::GrantRevoke { id, target } => {
            let Some(target) = parse_target(&target) else {
                return Reply::error(ErrorKind::BadRequest, "a target is SERVICE or SERVICE/TOOL");
            };
            changed(console, &id, |c| {
                c.revoke_grant(&id, by, &target.service, target.tool.as_deref())
            })
        }
        Request::ApprovalsList => {
            let all: Vec<_> = console
                .approvals()
                .iter()
                .map(|view| approval_info(console, view))
                .collect();
            Reply::ok(all)
        }
        Request::ApprovalBreakGlass { id, code } => break_glass(console, &id, by, Some(&code.0)),
        Request::ApprovalApprove {
            id,
            minutes,
            remember,
        } => {
            if console.break_glass.is_some() {
                return break_glass(console, &id, by, None);
            }
            let mode = match (minutes, remember) {
                (None, false) => ApproveMode::Once,
                (Some(minutes), false) => ApproveMode::Window { minutes },
                (None, true) => ApproveMode::Remember,
                (Some(_), true) => {
                    return Reply::error(
                        ErrorKind::BadRequest,
                        "give minutes or remember, not both",
                    );
                }
            };
            decided(console, &id, |c| c.approve(&id, by, mode))
        }
        Request::ApprovalDeny { id } => decided(console, &id, |c| c.deny(&id, by)),
        Request::WindowsList => {
            let all: Vec<WindowInfo> = console.windows().iter().map(window_info).collect();
            Reply::ok(all)
        }
        Request::WindowRevoke { session, target } => {
            let Some(target) = parse_target(&target) else {
                return Reply::error(ErrorKind::BadRequest, "a target is SERVICE or SERVICE/TOOL");
            };
            if !valid_id(&session) {
                return Reply::error(ErrorKind::NotFound, "unknown session");
            }
            match console.revoke_window(&session, &target, by) {
                Ok(()) => Reply::done(),
                Err(_) => Reply::error(ErrorKind::NotFound, "no window is open for that"),
            }
        }
        Request::Reload => match console.reload(by) {
            Ok(report) => Reply::ok(report),
            Err(err) => op_error(&err),
        },
    }
}

fn known_session(console: &Console, id: &str) -> Result<SessionView, Reply> {
    valid_id(id)
        .then(|| console.session(id))
        .flatten()
        .ok_or_else(|| Reply::error(ErrorKind::NotFound, "unknown session"))
}

/// Run a change on a known session and answer with the session as it is now.
fn changed(
    console: &Console,
    id: &str,
    change: impl FnOnce(&Console) -> Result<(), OpError>,
) -> Reply {
    if let Err(reply) = known_session(console, id) {
        return reply;
    }
    if let Err(err) = change(console) {
        return op_error(&err);
    }
    match console.session(id) {
        Some(view) => Reply::ok(session_info(&view)),
        None => Reply::done(),
    }
}

/// Only audit a server-known, socket-visible ID. Even a verified code is
/// not a decision: the normal approval path still has to commit the vote.
fn break_glass(console: &Console, id: &str, by: &str, code: Option<&str>) -> Reply {
    let view = valid_id(id).then(|| console.approval(id)).flatten();
    let (outcome, refusal) = match (&console.break_glass, code, &view) {
        (None, _, _) => (
            "disabled",
            Some(Reply::error(
                ErrorKind::BadRequest,
                "break-glass is disabled",
            )),
        ),
        (_, None, _) => (
            "required",
            Some(Reply::error(
                ErrorKind::BadRequest,
                "use approvals break-glass",
            )),
        ),
        (_, _, None) => (
            "unknown",
            Some(Reply::error(ErrorKind::NotFound, "unknown approval")),
        ),
        (_, _, Some(v)) if v.state != ApprovalState::Waiting => (
            "closed",
            Some(Reply::error(
                ErrorKind::BadRequest,
                "approval is not waiting",
            )),
        ),
        (Some(verifier), Some(code), _) => match verifier.verify(code) {
            Check::Verified => ("verified", None),
            Check::Rejected => (
                "rejected",
                Some(Reply::error(ErrorKind::BadRequest, "code not accepted")),
            ),
            Check::Limited => (
                "limited",
                Some(Reply::error(
                    ErrorKind::BadRequest,
                    "too many attempts; wait a minute",
                )),
            ),
            Check::Unavailable => (
                "unavailable",
                Some(Reply::error(ErrorKind::Failed, "verification unavailable")),
            ),
        },
    };
    let fields =
        json!({"by": by, "id": view.map(|v| v.id), "verification": "totp", "outcome": outcome});
    if let Err(err) = console.audit_required("break_glass", fields) {
        return op_error(&err);
    }
    if let Some(reply) = refusal {
        return reply;
    }
    decided(console, id, |c| c.approve(id, by, ApproveMode::Once))
}

/// Decide a known approval and answer with it as it is now.
fn decided(
    console: &Console,
    id: &str,
    decide: impl FnOnce(&Console) -> Result<(), OpError>,
) -> Reply {
    if !valid_id(id) || console.approval(id).is_none() {
        return Reply::error(ErrorKind::NotFound, "unknown approval");
    }
    if let Err(err) = decide(console) {
        return op_error(&err);
    }
    match console.approval(id) {
        Some(view) => Reply::ok(approval_info(console, &view)),
        None => Reply::done(),
    }
}

fn op_error(err: &OpError) -> Reply {
    let kind = if err.is_invalid() {
        ErrorKind::BadRequest
    } else {
        ErrorKind::Failed
    };
    Reply::error(kind, err.message())
}

fn parse_target(text: &str) -> Option<Target> {
    match text.split_once('/') {
        Some((service, tool)) => (valid_name(service) && valid_name(tool)).then(|| Target {
            service: service.to_string(),
            tool: Some(tool.to_string()),
        }),
        None => valid_name(text).then(|| Target {
            service: text.to_string(),
            tool: None,
        }),
    }
}

fn session_info(view: &SessionView) -> SessionInfo {
    let state = if view.stopped {
        SessionState::Ended
    } else if view.open {
        SessionState::Open
    } else {
        SessionState::Expired
    };
    SessionInfo {
        id: view.id.clone(),
        label: view.label.clone(),
        started_by: view.started_by.clone(),
        vault: view.vault.clone(),
        state,
        ends_unix: view.ends_unix,
        ends: rfc3339(view.ends_unix),
        services: view.services.clone(),
        grants: view.grants.clone(),
    }
}

fn approval_info(console: &Console, view: &ApprovalView) -> ApprovalInfo {
    let state = match view.state {
        ApprovalState::Waiting => "waiting",
        ApprovalState::Approved => "approved",
        ApprovalState::Denied => "denied",
        ApprovalState::TimedOut => "timed_out",
        ApprovalState::Cancelled => "cancelled",
    };
    let offers = match (view.state, view.standing) {
        (ApprovalState::Waiting, _) if console.break_glass.is_some() => vec!["break-glass"],
        (ApprovalState::Waiting, true)
            if matches!(view.method.as_str(), "SSH" | "GIT") =>
        {
            vec!["once", "window"]
        }
        (ApprovalState::Waiting, true) => vec!["once", "window", "remember"],
        (ApprovalState::Waiting, false) => vec!["once"],
        _ => Vec::new(),
    };
    ApprovalInfo {
        id: view.id.clone(),
        state: state.to_string(),
        mode: view.mode.map(|mode| mode.name().to_string()),
        session: view.session_id.clone(),
        session_label: view.session_label.clone(),
        service: view.service.clone(),
        tool: view.tool.clone(),
        method: view.method.clone(),
        host: view.host.clone(),
        path: view.path.clone(),
        query: view.query.clone(),
        body_len: view.body_len,
        body_sha256: view.body_sha256.clone(),
        secs_left: view.secs_left,
        by: view.by.clone(),
        offers: offers.into_iter().map(str::to_string).collect(),
    }
}

fn window_info(view: &WindowView) -> WindowInfo {
    WindowInfo {
        session: view.session_id.clone(),
        session_label: view.session_label.clone(),
        service: view.service.clone(),
        tool: view.tool.clone(),
        opened_unix: view.opened_unix,
        until_unix: view.until_unix,
        until: rfc3339(view.until_unix),
        by: view.by.clone(),
    }
}
