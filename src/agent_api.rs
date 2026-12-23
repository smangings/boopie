//! What the proxy tells an agent about its own session, shared by the proxy
//! (`console::proxy`) and `boopie status`, `services`, `check` and `request`.
//!
//! Names, hosts, permissions, and state only. No type here holds a session
//! token or a credential value, and no field names a credential file.

use serde::{Deserialize, Serialize};

use crate::permission::Permission;

/// Origin-form paths under this prefix are answered by the proxy itself.
/// An absolute `http://host/...` target is always a service call, so the two
/// cannot collide.
pub const ROUTE_PREFIX: &str = "/.boopie/";
/// `GET`: the session the token belongs to, and its services.
pub const SESSION_ROUTE: &str = "/.boopie/v1/session";
/// `POST` a [`CheckRequest`]: run the policy for one call without sending it.
pub const CHECK_ROUTE: &str = "/.boopie/v1/check";
/// `POST` an [`ElevationRequest`] and wait for one decision.
pub const REQUEST_ROUTE: &str = "/.boopie/v1/request";
pub const MAX_REQUEST_BODY: usize = 4096;
/// `POST` an [`SshSignRequest`]: sign an SSH login with a key the session lists.
pub const SSH_SIGN_ROUTE: &str = "/.boopie/v1/ssh/sign";
/// `POST` a [`GitSignRequest`]: sign a git commit or tag with a key the session lists.
pub const GIT_SIGN_ROUTE: &str = "/.boopie/v1/git/sign";
/// Largest SSH sign request body the proxy reads.
pub const MAX_SSH_SIGN_BODY: usize = 64 * 1024;
/// Largest git payload (a commit or tag object) boopie signs.
pub const MAX_GIT_PAYLOAD: usize = 256 * 1024;
/// Largest git sign request body: the payload in base64, and the rest.
pub const MAX_GIT_SIGN_BODY: usize = MAX_GIT_PAYLOAD / 3 * 4 + 8 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevationRequest {
    pub service: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub minutes: u32,
    pub reason: String,
}

impl std::fmt::Debug for ElevationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ElevationRequest [private]")
    }
}

impl ElevationRequest {
    pub(crate) fn valid(&self) -> bool {
        let safe = crate::console::safe_request_text;
        let name = |s: &str| crate::secrets::valid_name(s) && safe(s);
        name(&self.service)
            && self.tool.as_deref().is_none_or(name)
            && (1..=crate::console::MAX_WINDOW_MINUTES).contains(&self.minutes)
            && self.reason.len() <= 240
            && !self.reason.trim().is_empty()
            && !self.reason.chars().any(crate::util::is_display_control)
            && safe(&self.reason)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevationReport {
    pub until_unix: u64,
}

/// Set on every refusal or error the proxy writes itself. An upstream copy
/// is dropped, so an error without it came from the service.
pub const DECISION_HEADER: &str = "x-boopie-decision";
/// Count of replacements and headers dropped for a matching name (the
/// injected value or a known token format). An upstream copy is dropped.
pub const REDACTED_HEADER: &str = "x-boopie-redacted";
/// Largest check request body the proxy reads.
pub const MAX_CHECK_BODY: usize = 4096;

/// Why the proxy answered instead of the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// 407: no session token, or one that matches no session.
    Unauthenticated,
    /// 403: the policy refused the call.
    Denied,
    /// 403: a person denied the approval.
    ApprovalDenied,
    /// 403: nobody answered the approval in time.
    ApprovalTimeout,
    /// 429: a rate limit is spent.
    RateLimited,
    /// 503: too many requests or approvals at once.
    Busy,
    /// 408: the request did not arrive in time.
    Timeout,
    /// 502: the service failed, or its response was too large.
    UpstreamError,
    /// 502: the credential could not be read; nothing was sent.
    CredentialUnavailable,
    /// 400 or 405: the request was not accepted as sent.
    BadRequest,
    /// 404: no proxy route by that path.
    NotFound,
}

impl Decision {
    pub const ALL: [Decision; 11] = [
        Self::Unauthenticated,
        Self::Denied,
        Self::ApprovalDenied,
        Self::ApprovalTimeout,
        Self::RateLimited,
        Self::Busy,
        Self::Timeout,
        Self::UpstreamError,
        Self::CredentialUnavailable,
        Self::BadRequest,
        Self::NotFound,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Denied => "denied",
            Self::ApprovalDenied => "approval_denied",
            Self::ApprovalTimeout => "approval_timeout",
            Self::RateLimited => "rate_limited",
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::UpstreamError => "upstream_error",
            Self::CredentialUnavailable => "credential_unavailable",
            Self::BadRequest => "bad_request",
            Self::NotFound => "not_found",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Open,
    /// The end time passed. The operator can move it, which reopens it.
    Expired,
    /// Someone ended it. That is final.
    Ended,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Expired => "expired",
            Self::Ended => "ended",
        }
    }
}

/// `GET /.boopie/v1/session`. A session that is not open lists no services.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReport {
    pub id: String,
    pub label: String,
    pub vault: String,
    pub state: SessionState,
    pub ends_unix: u64,
    pub ends: String,
    pub services: Vec<ServiceInfo>,
    /// SSH keys the session lists. Older proxies leave this out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<SshKeyInfo>,
}

/// One SSH key the session may sign with: its public half, and where it
/// may sign. Nothing here names the private key's file or secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyInfo {
    pub name: String,
    /// `ssh-ed25519 AAAA... <name>`, as in a `.pub` file.
    pub public_key: String,
    pub fingerprint: String,
    pub hosts: Vec<SshHostInfo>,
    pub repos: Vec<SshRepoInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshHostInfo {
    pub name: String,
    pub host_key_fingerprint: String,
    pub users: Vec<String>,
    pub permission: Permission,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshRepoInfo {
    pub repo: String,
    pub permission: Permission,
}

/// The body of `POST /.boopie/v1/ssh/sign`. Byte fields are standard base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshSignRequest {
    pub public_key: String,
    pub data: String,
    #[serde(default)]
    pub binds: Vec<SshBind>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshBind {
    pub host_key: String,
    pub session_id: String,
    pub signature: String,
    pub forwarding: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSignReply {
    pub signature: String,
}

/// The body of `POST /.boopie/v1/git/sign`. `repo` is the requester's word.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitSignRequest {
    pub public_key: String,
    pub namespace: String,
    pub repo: String,
    pub payload: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSignReply {
    pub signature: String,
}

/// One service in the session. `permission` is this session's: a session
/// grant replaces the configured value. Rules still apply on top; `check`
/// answers for one call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub host: String,
    pub scheme: String,
    pub permission: Permission,
    pub tools: Vec<ToolInfo>,
}

/// `methods` empty means any method the proxy accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub methods: Vec<String>,
    pub path: String,
    pub permission: Permission,
}

/// The body of `POST /.boopie/v1/check`. `url` is what the agent would send
/// to the proxy: `http://<service-host>/<path>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRequest {
    pub method: String,
    pub url: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Forwarded at once.
    Allow,
    /// Held until a person approves it.
    Approval,
    /// Refused.
    Deny,
    /// Refused until the rate window rolls over.
    RateLimited,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Approval => "approval",
            Self::Deny => "deny",
            Self::RateLimited => "rate_limited",
        }
    }
}

/// What the policy would do with one call, and the step that decided it.
/// `step` is the number in the order in docs/reference/policy.md.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub outcome: Outcome,
    pub method: String,
    pub host: String,
    pub path: String,
    pub step: u8,
    pub reason: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Set with `rule`: `global`, `vault`, or `service`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<Permission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_words_round_trip_and_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for decision in Decision::ALL {
            assert!(seen.insert(decision.as_str()));
            assert_eq!(Decision::parse(decision.as_str()), Some(decision));
        }
        assert_eq!(Decision::parse("allowed"), None);
    }

    #[test]
    fn routes_live_under_the_prefix() {
        assert!(SESSION_ROUTE.starts_with(ROUTE_PREFIX));
        assert!(CHECK_ROUTE.starts_with(ROUTE_PREFIX));
        assert!(SSH_SIGN_ROUTE.starts_with(ROUTE_PREFIX));
        assert!(GIT_SIGN_ROUTE.starts_with(ROUTE_PREFIX));
        let json = serde_json::to_string(&Outcome::RateLimited).expect("encode");
        assert_eq!(json, "\"rate_limited\"");
    }
}
