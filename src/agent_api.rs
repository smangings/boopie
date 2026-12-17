//! What the proxy tells an agent about its own session, shared by the proxy
//! (`console::proxy`) and `boopie status`, `services`, `check`, `ssh-keys`,
//! `ssh-agent`, and `-Y sign`.
//!
//! Names, hosts, permissions, state, public keys, and what to sign. No type
//! here holds a session token, a credential value, or a private key, and no
//! field names a credential file or secret.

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
/// Set on every refusal or error the proxy writes itself. An upstream copy
/// is dropped, so an error without it came from the service.
pub const DECISION_HEADER: &str = "x-boopie-decision";
/// Largest check request body the proxy reads.
pub const MAX_CHECK_BODY: usize = 4096;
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

/// A host the key may sign a login for, by its host key. `users` empty
/// means any user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshHostInfo {
    pub name: String,
    pub host_key_fingerprint: String,
    pub users: Vec<String>,
    pub permission: Permission,
}

/// A repository pattern the key may sign commits and tags for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshRepoInfo {
    pub repo: String,
    pub permission: Permission,
}

/// The body of `POST /.boopie/v1/ssh/sign`: what an SSH client asked the
/// agent to sign, and the last `session-bind@openssh.com` on that agent
/// connection. Byte fields are standard base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshSignRequest {
    /// The key's wire blob.
    pub public_key: String,
    /// The data to sign: an SSH user-authentication request.
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<SshBind>,
}

/// `session-bind@openssh.com`: the host key, the session ID, the host's
/// signature over it, and whether that hop only forwards the agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshBind {
    pub host_key: String,
    pub session_id: String,
    pub signature: String,
    pub forwarding: bool,
}

/// The SSH signature blob, in standard base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSignReply {
    pub signature: String,
}

/// The body of `POST /.boopie/v1/git/sign`. `repo` is `host/path`, the
/// requester's word: a commit does not name its repository. The console
/// hashes `payload` itself, so what it shows is what it signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitSignRequest {
    /// The key's wire blob, in standard base64.
    pub public_key: String,
    /// `git`, the namespace git signs in.
    pub namespace: String,
    pub repo: String,
    /// The commit or tag object, in standard base64.
    pub payload: String,
}

/// The armored SSHSIG, as `ssh-keygen -Y sign` writes it.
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
/// `step` is the number in the README's trust-model order.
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
        const { assert!(MAX_GIT_SIGN_BODY > MAX_GIT_PAYLOAD * 4 / 3) };
        let json = serde_json::to_string(&Outcome::RateLimited).expect("encode");
        assert_eq!(json, "\"rate_limited\"");
    }
}
