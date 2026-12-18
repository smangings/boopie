//! The operator socket's wire format, shared by the console and
//! `boopie admin`.
//!
//! One request per connection: a JSON object on one line, answered by one
//! JSON line, then the console closes the connection. Only a peer whose
//! kernel-reported user (`SO_PEERCRED`) is root or the user the console
//! runs as gets past the first read; anyone else gets a `refused` reply.
//! Those users can already read the state and credentials directories, so
//! the socket gives them nothing they do not hold. It gives nothing at all
//! to the login gate's user or anyone else who can reach the admin page.

use serde::{Deserialize, Serialize};

use crate::agent_api::SessionState;
use crate::permission::Permission;

/// The socket path, for the console and for `boopie admin`.
pub const SOCKET_VAR: &str = "BOOPIE_ADMIN_SOCKET";
/// The longest request line the console reads.
pub const MAX_REQUEST: usize = 64 * 1024;
/// The longest reply line `boopie admin` reads.
pub const MAX_REPLY: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretAction {
    Set,
    Rotate,
    Delete,
}

/// Only the private socket serializes this type. Never include the input in Debug.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretChange {
    pub action: SecretAction,
    pub scope: Option<String>,
    pub name: String,
    pub value: zeroize::Zeroizing<String>,
}

impl std::fmt::Debug for SecretChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretChange([redacted])")
    }
}

/// Only the socket encoder should ever print a code, not request diagnostics.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovalCode(pub zeroize::Zeroizing<String>);

impl std::fmt::Debug for ApprovalCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// What the operator asks for. A target is `service` or `service/tool`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    SecretChange {
        change: SecretChange,
    },
    KillSwitch {
        action: SwitchAction,
    },
    SessionsList,
    SessionGet {
        id: String,
    },
    SessionCreate {
        label: String,
        vault: String,
        services: Vec<String>,
        hours: u64,
    },
    /// Set the end time `hours` from now. Reopens a session that only expired.
    SessionExtend {
        id: String,
        hours: u64,
    },
    SessionEnd {
        id: String,
    },
    ServicesAdd {
        id: String,
        services: Vec<String>,
    },
    ServicesRemove {
        id: String,
        services: Vec<String>,
    },
    GrantsList {
        id: String,
    },
    GrantSet {
        id: String,
        target: String,
        permission: Permission,
    },
    GrantRevoke {
        id: String,
        target: String,
    },
    ApprovalsList,
    /// Once, unless `minutes` (a window) or `remember` (a grant of always).
    ApprovalApprove {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        minutes: Option<u32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        remember: bool,
    },
    ApprovalBreakGlass {
        id: String,
        code: ApprovalCode,
    },
    ApprovalDeny {
        id: String,
    },
    WindowsList,
    WindowRevoke {
        session: String,
        target: String,
    },
    Reload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchAction {
    Status,
    On,
    Off,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SwitchStatus {
    pub paused: bool,
    pub revision: u64,
    pub shared: bool,
}

impl SwitchStatus {
    pub fn scope(&self) -> &'static str {
        if self.shared {
            "console and brokers using the same control directory"
        } else {
            "console only"
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// The request was not valid, or the console refused the change.
    BadRequest,
    /// No session, approval, or window has that id.
    NotFound,
    /// The peer is not root or the console's own user.
    Refused,
    /// The change was valid and could not be saved.
    Failed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

impl Reply {
    pub fn ok(result: impl Serialize) -> Self {
        match serde_json::to_value(result) {
            Ok(value) => Self {
                ok: true,
                error: None,
                message: None,
                result: Some(value),
            },
            Err(_) => Self::error(ErrorKind::Failed, "cannot encode the reply"),
        }
    }

    pub fn done() -> Self {
        Self {
            ok: true,
            error: None,
            message: None,
            result: None,
        }
    }

    pub fn error(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(kind),
            message: Some(message.into()),
            result: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantInfo {
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub permission: Permission,
    /// A restriction on every call to this service, not only the named tool.
    #[serde(default)]
    pub stale: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub label: String,
    pub started_by: String,
    pub vault: String,
    pub state: SessionState,
    pub ends_unix: u64,
    pub ends: String,
    pub services: Vec<String>,
    pub grants: Vec<GrantInfo>,
}

/// `session_create`. The token is in this reply and nowhere else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Created {
    pub session: SessionInfo,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalInfo {
    pub id: String,
    /// `waiting`, `approved`, `denied`, `cancelled`, or `timed_out`.
    pub state: String,
    /// How it was approved: `once`, `window`, or `remember`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub session: String,
    pub session_label: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub body_len: usize,
    pub body_sha256: String,
    pub secs_left: u64,
    pub by: String,
    /// The ways it can be approved while it waits: `once`, and `window`
    /// and `remember` when the call maps to one service and tool and no
    /// approval rule holds it. Only `break-glass` when socket TOTP is on.
    pub offers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowInfo {
    pub session: String,
    pub session_label: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub opened_unix: u64,
    pub until_unix: u64,
    pub until: String,
    pub by: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip_and_unknown_fields_are_refused() {
        let all = [
            Request::SessionsList,
            Request::SessionCreate {
                label: "agent".into(),
                vault: "agents".into(),
                services: vec!["example-api".into()],
                hours: 4,
            },
            Request::GrantSet {
                id: "a".repeat(32),
                target: "example-api/read".into(),
                permission: Permission::Always,
            },
            Request::ApprovalApprove {
                id: "b".repeat(32),
                minutes: Some(15),
                remember: false,
            },
            Request::Reload,
        ];
        for request in all {
            let line = serde_json::to_string(&request).expect("encode");
            assert!(!line.contains('\n'));
            let back: Request = serde_json::from_str(&line).expect("decode");
            assert_eq!(back, request);
        }
        let once: Request =
            serde_json::from_str(r#"{"op":"approval_approve","id":"x"}"#).expect("decode");
        assert_eq!(
            once,
            Request::ApprovalApprove {
                id: "x".into(),
                minutes: None,
                remember: false
            }
        );
        for bad in [
            r#"{"op":"session_end","id":"x","by":"someone"}"#,
            r#"{"op":"approval_break_glass","id":"x","code":"y","remember":true}"#,
            r#"{"op":"approval_break_glass","id":"x","code":"y","minutes":1}"#,
            r#"{"op":"approval_break_glass","id":"x","code":"y","by":"uid:0"}"#,
            r#"{"op":"drop_everything"}"#,
            r#"{"id":"x"}"#,
            r#"{"op":"grant_set","id":"x","target":"s","permission":"sometimes"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(bad).is_err(), "{bad}");
        }
    }
}
