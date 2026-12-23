//! SSH logins and git signatures with keys the console holds.
//!
//! An SSH login, first refusal wins:
//! 1. The session is open and lists the key.
//! 2. The data is a public-key login for that key. git signatures go
//!    through `boopie -Y sign`, not the agent.
//! 3. The agent connection is bound to a host (`session-bind@openssh.com`):
//!    every signature verifies, and only the final binding is a login,
//!    for the same SSH session as the request.
//! 4. The key allows every forwarding host and the final host and user.
//! 5. The entry's permission: never refuses, approval holds, always signs.
//!
//! A git signature:
//! 1. The session is open and lists the key.
//! 2. The namespace is `git`, and the repo is `host/path`.
//! 3. The first of the key's `repos` that matches decides: never refuses,
//!    approval holds, always signs. No match refuses.
//!
//! The private key is read (from its file, or fetched from the secret store)
//! only to sign, after that decision and any approval. It is not cached, and
//! nothing here writes it, the data, or the signature to the audit log.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::config::{Permission, TrustConfig};
use super::sessions::{Session, SessionStore};
use super::ssh_keys::SshKey;
use super::{
    Console, Pending, PendingRequest, SshHoldNow, Stop, config::Source, deny_stop, lock,
};
use crate::agent_api::{
    Decision, GitSignReply, GitSignRequest, MAX_GIT_PAYLOAD, SshSignReply, SshSignRequest,
};
use crate::git_sign::{NAMESPACE, valid_repo};
use crate::ssh::{self, Bind, PrivateKey, PublicKey};
use crate::util::{clean_text, unix_now};

/// What an agent asked the console to sign.
#[derive(Clone, Debug)]
pub(crate) enum SshRequest {
    Login {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        binds: Vec<Bind>,
    },
    Git {
        key_blob: Vec<u8>,
        namespace: String,
        repo: String,
        payload: Vec<u8>,
    },
}

impl SshRequest {
    pub(crate) fn login_from_json(body: &[u8]) -> Result<Self, &'static str> {
        let request: SshSignRequest = serde_json::from_slice(body)
            .map_err(|_| "send {\"public_key\": ..., \"data\": ..., \"binds\": [...]}")?;
        if request.binds.len() > ssh::MAX_BINDS {
            return Err("too many host bindings");
        }
        let mut binds = Vec::with_capacity(request.binds.len());
        for bind in request.binds {
            binds.push(Bind {
                host_key: b64(&bind.host_key, 4096)?,
                session_id: b64(&bind.session_id, 64)?,
                signature: b64(&bind.signature, 4096)?,
                forwarding: bind.forwarding,
            });
        }
        Ok(Self::Login {
            key_blob: b64(&request.public_key, 1024)?,
            data: b64(&request.data, 16 * 1024)?,
            binds,
        })
    }

    pub(crate) fn git_from_json(body: &[u8]) -> Result<Self, &'static str> {
        let request: GitSignRequest = serde_json::from_slice(body).map_err(|_| {
            "send {\"public_key\": ..., \"namespace\": \"git\", \"repo\": ..., \"payload\": ...}"
        })?;
        Ok(Self::Git {
            key_blob: b64(&request.public_key, 1024)?,
            namespace: request.namespace,
            repo: request.repo,
            payload: b64(&request.payload, MAX_GIT_PAYLOAD)?,
        })
    }

    fn key_blob(&self) -> &[u8] {
        match self {
            Self::Login { key_blob, .. } | Self::Git { key_blob, .. } => key_blob,
        }
    }
}

fn b64(text: &str, max: usize) -> Result<Vec<u8>, &'static str> {
    if text.len() > max.div_ceil(3) * 4 {
        return Err("a field is too large");
    }
    STANDARD
        .decode(text)
        .map_err(|_| "byte fields must be standard base64")
}

/// Why the console will not sign. `status` is 400 for a request it cannot
/// read and 403 for a policy refusal.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub status: u16,
    pub reason: &'static str,
    pub message: String,
}

fn refuse(reason: &'static str, message: impl Into<String>) -> Refusal {
    Refusal {
        status: 403,
        reason,
        message: message.into(),
    }
}

fn bad(message: impl Into<String>) -> Refusal {
    Refusal {
        status: 400,
        reason: "bad_request",
        message: message.into(),
    }
}

/// The key, and what it would sign. Names and fingerprints only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SshAsk {
    pub key: String,
    pub key_fingerprint: String,
    pub target: SshTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SshTarget {
    Login {
        host: String,
        host_fingerprint: String,
        user: String,
        via: Vec<String>,
    },
    Git {
        repo: String,
        object: String,
        title: String,
        author: String,
    },
}

impl SshTarget {
    pub(crate) fn via_suffix(&self) -> String {
        match self {
            Self::Login { via, .. } if !via.is_empty() => format!(" via {}", via.join(", ")),
            _ => String::new(),
        }
    }

    pub(crate) fn method(&self) -> &'static str {
        match self {
            Self::Login { .. } => "SSH",
            Self::Git { .. } => "GIT",
        }
    }

    pub(crate) fn host(&self) -> &str {
        match self {
            Self::Login {
                host_fingerprint, ..
            } => host_fingerprint,
            Self::Git { repo, .. } => repo,
        }
    }

    pub(crate) fn path(&self) -> &str {
        match self {
            Self::Login { user, .. } => user,
            Self::Git { repo, .. } => repo,
        }
    }
}

/// A request the policy allows, and what to sign for it.
#[derive(Clone, Debug)]
pub(crate) struct Allowed {
    pub key: SshKey,
    pub ask: SshAsk,
    pub permission: Permission,
    pub step_up: bool,
    pub two_person: bool,
    pub to_sign: Vec<u8>,
    /// `Some(namespace)` for a git signature, which is returned armored.
    pub namespace: Option<String>,
}

/// One signature to make, once the policy (and a person) allowed it.
#[derive(Clone)]
pub(crate) struct SignJob {
    pub session_id: String,
    pub request: SshRequest,
    pub allowed: Allowed,
}

pub(crate) enum SshStart {
    Sign(SignJob),
    Hold(SshHoldNow, SignJob),
    Stop(Stop),
}

/// Run the policy for one request. See the module docs for the order.
pub(crate) fn decide(
    config: &TrustConfig,
    session: &Session,
    now: u64,
    request: &SshRequest,
) -> Result<Allowed, Refusal> {
    if !session.is_open(now) {
        return Err(refuse("session_ended", "the session is not open"));
    }
    let public = PublicKey::from_blob(request.key_blob())
        .map_err(|_| bad("public_key is not an ssh-ed25519 key"))?;
    let key = config
        .vault(&session.vault)
        .and_then(|vault| vault.ssh_keys.iter().find(|k| k.public == public))
        .filter(|key| session.ssh_keys.contains(&key.name))
        .ok_or_else(|| {
            refuse(
                "key_not_in_session",
                format!("no SSH key in this session is {}", public.fingerprint()),
            )
        })?;
    match request {
        SshRequest::Login { data, binds, .. } => decide_login(key, data, binds),
        SshRequest::Git {
            namespace,
            repo,
            payload,
            ..
        } => decide_git(key, namespace, repo, payload),
    }
}

fn decide_login(key: &SshKey, data: &[u8], binds: &[Bind]) -> Result<Allowed, Refusal> {
    if ssh::is_sshsig(data) {
        return Err(refuse(
            "use_git_sign",
            "git signatures go through boopie -Y sign (gpg.ssh.program), not the agent",
        ));
    }
    let login = ssh::parse_userauth(data).map_err(bad)?;
    if login.key_blob != key.public.blob() {
        return Err(bad("the login names another key than public_key"));
    }
    let (bind, hops) = binds.split_last().ok_or_else(|| {
        refuse(
            "no_host_binding",
            "the SSH client did not bind the agent to a host (session-bind@openssh.com, \
OpenSSH 8.9 or later)",
        )
    })?;
    if binds.len() > ssh::MAX_BINDS || hops.iter().any(|hop| !hop.forwarding) {
        return Err(bad("invalid host binding chain"));
    }
    for (i, item) in binds.iter().enumerate() {
        if item.session_id.is_empty()
            || item.session_id.len() > 64
            || binds[..i]
                .iter()
                .any(|prev| prev.session_id == item.session_id)
        {
            return Err(bad("invalid or repeated host binding session ID"));
        }
    }
    if bind.forwarding {
        return Err(refuse(
            "forwarding_hop",
            "the last host binding is an agent-forwarding hop, not a login",
        ));
    }
    let verify = |item: &Bind| {
        item.verified_host()
            .map_err(|e| refuse("host_unverified", e))
    };
    let hop_keys = hops.iter().map(verify).collect::<Result<Vec<_>, _>>()?;
    let host = verify(bind)?;
    if bind.session_id != login.session_id {
        return Err(refuse(
            "session_mismatch",
            "the login is for another SSH session than the host binding",
        ));
    }
    if login.host_key.as_ref().is_some_and(|k| *k != bind.host_key) {
        return Err(refuse(
            "session_mismatch",
            "the login names another host key than the host binding",
        ));
    }
    let mut via = Vec::with_capacity(hop_keys.len());
    for hop in hop_keys {
        let entry = key
            .host(&hop)
            .filter(|h| h.permission != Permission::Never)
            .ok_or_else(|| {
                refuse(
                    "hop_not_allowed",
                    format!(
                        "key {} does not allow forwarding via host key {}",
                        key.name,
                        hop.fingerprint()
                    ),
                )
            })?;
        via.push(entry.name.clone());
    }
    let entry = key.host(&host).ok_or_else(|| {
        refuse(
            "host_not_allowed",
            format!(
                "key {} does not sign in to the host with key {}",
                key.name,
                host.fingerprint()
            ),
        )
    })?;
    if !entry.allows_user(&login.user) {
        return Err(refuse(
            "user_not_allowed",
            format!(
                "key {} does not sign in to {} as {}",
                key.name, entry.name, login.user
            ),
        ));
    }
    if entry.permission == Permission::Never {
        return Err(refuse(
            "never",
            format!("key {} may never sign in to {}", key.name, entry.name),
        ));
    }
    Ok(Allowed {
        key: key.clone(),
        ask: SshAsk {
            key: key.name.clone(),
            key_fingerprint: key.public.fingerprint(),
            target: SshTarget::Login {
                host: entry.name.clone(),
                host_fingerprint: host.fingerprint(),
                user: login.user,
                via,
            },
        },
        permission: entry.permission,
        step_up: entry.step_up,
        two_person: entry.two_person,
        to_sign: data.to_vec(),
        namespace: None,
    })
}

fn decide_git(
    key: &SshKey,
    namespace: &str,
    repo: &str,
    payload: &[u8],
) -> Result<Allowed, Refusal> {
    if namespace != NAMESPACE {
        return Err(bad(format!(
            "boopie signs only in the {NAMESPACE} namespace"
        )));
    }
    if !valid_repo(repo) {
        return Err(bad(
            "repo must be host/path, such as example.com/team/project",
        ));
    }
    let entry = key.repo(repo).ok_or_else(|| {
        refuse(
            "repo_not_allowed",
            format!("key {} does not sign for {repo}", key.name),
        )
    })?;
    if entry.permission == Permission::Never {
        return Err(refuse(
            "never",
            format!("key {} may never sign for {repo}", key.name),
        ));
    }
    let (object, title, author) = git_summary(payload);
    Ok(Allowed {
        key: key.clone(),
        ask: SshAsk {
            key: key.name.clone(),
            key_fingerprint: key.public.fingerprint(),
            target: SshTarget::Git {
                repo: repo.to_string(),
                object,
                title,
                author,
            },
        },
        permission: entry.permission,
        step_up: entry.step_up,
        two_person: entry.two_person,
        to_sign: ssh::sshsig_signed_data(namespace, payload),
        namespace: Some(namespace.to_string()),
    })
}

/// What kind of object a git payload is, its first message line, and who
/// wrote it, for the approval. Control characters are removed.
pub(crate) fn git_summary(payload: &[u8]) -> (String, String, String) {
    let text = String::from_utf8_lossy(payload);
    let (head, body) = text.split_once("\n\n").unwrap_or((&text, ""));
    let mut object = "data";
    let mut author = "";
    for (i, line) in head.lines().enumerate() {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        match key {
            "tree" if i == 0 => object = "commit",
            "object" if i == 0 => object = "tag",
            "certificate" if i == 0 => object = "push certificate",
            "author" | "tagger" | "pusher" => {
                author = value.find('>').map_or(value, |end| &value[..=end]);
            }
            _ => {}
        }
    }
    let title = body
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");
    (
        object.to_string(),
        clean_text(title, 120),
        clean_text(author, 120),
    )
}

/// The key file, parsed and checked against the configured public key. An
/// error names the file, never its text.
pub(super) fn key_from_file(creds: &Path, key: &SshKey) -> Result<PrivateKey, String> {
    let Source::File(name) = &key.source else {
        return Err("not a key file".into());
    };
    let text = super::read_ssh_key(creds, name)?;
    let private = PrivateKey::parse_openssh(&text).map_err(|e| format!("{name}: {e}"))?;
    check_public(private, key).map_err(|e| format!("{name}: {e}"))
}

fn check_public(private: PrivateKey, key: &SshKey) -> Result<PrivateKey, &'static str> {
    if private.public() == key.public {
        Ok(private)
    } else {
        Err("the private key is not the one public_key names")
    }
}

impl Console {
    /// Run the policy for one request and queue an approval when it needs
    /// one. Nothing is read or signed yet.
    pub(crate) fn start_ssh(
        &self,
        token: &str,
        process_bound: bool,
        route: &str,
        request: SshRequest,
    ) -> SshStart {
        let session = {
            let inner = lock(&self.inner);
            if self.require_running(&inner).is_err() {
                return SshStart::Stop(deny_stop(403, "releases paused".into()));
            }
            inner.sessions.find_proxy(token, process_bound).cloned()
        };
        let Some(session) = session else {
            self.audit_throttled(
                "ssh_deny",
                "anon\tsession refused",
                json!({"route": route, "message": "session refused"}),
            );
            return SshStart::Stop(Stop {
                status: 407,
                message: "session refused".into(),
                retry_after: None,
                decision: Decision::Unauthenticated,
            });
        };
        if session.machine_id.is_some() || session.process_bound {
            return SshStart::Stop(self.ssh_refused(
                &session.id,
                route,
                refuse(
                    "session_bound",
                    "machine and process-bound sessions cannot list or use SSH keys",
                ),
            ));
        }
        let config = self.config();
        let mut allowed = match decide(&config, &session, unix_now(), &request) {
            Ok(allowed) => allowed,
            Err(refusal) => return SshStart::Stop(self.ssh_refused(&session.id, route, refusal)),
        };
        self.apply_ssh_policy(&session, &mut allowed);
        let mut job = SignJob {
            session_id: session.id.clone(),
            request,
            allowed,
        };
        match self.recheck_ssh(&job, route, false, false) {
            Ok(allowed) => job.allowed = allowed,
            Err(stop) => return SshStart::Stop(stop),
        }
        if job.allowed.permission == Permission::Always {
            return SshStart::Sign(job);
        }
        match self.hold_ssh(&session, job) {
            Ok(pair) => SshStart::Hold(pair.0, pair.1),
            Err(stop) => SshStart::Stop(stop),
        }
    }

    fn apply_ssh_policy(&self, session: &Session, allowed: &mut Allowed) {
        let inner = lock(&self.inner);
        if let Some(vault) = inner.config.vault(&session.vault)
            && vault.services.iter().any(|service| service.two_person)
        {
            allowed.two_person = true;
        }
        let revoked = match &allowed.ask.target {
            SshTarget::Login { host, .. } => {
                inner
                    .always
                    .revoked(&session.vault, "ssh_host", &allowed.key.name, host)
            }
            SshTarget::Git { repo, .. } => inner.config.ssh_key(&session.vault, &allowed.key.name).is_some_and(
                |key| {
                    key.repo(repo).is_some_and(|entry| {
                        inner
                            .always
                            .revoked(&session.vault, "ssh_repo", &allowed.key.name, &entry.repo)
                    })
                },
            ),
        };
        if allowed.permission == Permission::Always
            && (revoked || self.break_glass.is_some())
        {
            allowed.permission = Permission::Approval;
        }
        if allowed.permission == Permission::Approval
            && !allowed.step_up
            && !allowed.two_person
            && inner.ssh_windows.covering(
                &session.id,
                &allowed.key.name,
                &window_target(&allowed.ask),
                &ssh_basis(session, allowed),
                Instant::now(),
            ).is_some()
        {
            allowed.permission = Permission::Always;
        }
    }

    fn hold_ssh(&self, session: &Session, job: SignJob) -> Result<(SshHoldNow, SignJob), Stop> {
        let mut inner = lock(&self.inner);
        if self.require_running(&inner).is_err() {
            return Err(deny_stop(403, "releases paused".into()));
        }
        let Some(prompt) = self.schedule.start() else {
            drop(inner);
            self.schedule.record(crate::schedule::Outcome::Denied, None);
            self.metrics.denied.inc();
            self.audit_throttled(
                "ssh_deny",
                &format!("{}\tquiet", session.id),
                json!({"session": session.id, "vault": session.vault, "message": "quiet hours"}),
            );
            return Err(deny_stop(403, "quiet hours".into()));
        };
        inner.check_capacity(&session.id)?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let id = crate::util::random_hex(16);
        let wait = Instant::now() + self.approval_wait;
        let standing = !job.allowed.step_up && !job.allowed.two_person;
        let mut pending = Pending {
            prompt,
            public_label: false,
            vault: session.vault.clone(),
            two_person: job.allowed.two_person,
            step_up: job.allowed.step_up.then(crate::passkey::StepUp::default),
            first: None,
            id: id.clone(),
            session_id: session.id.clone(),
            session_label: session.label.clone(),
            service: job.allowed.key.name.clone(),
            request: PendingRequest::Ssh(Box::new(super::HeldSign {
                ask: job.allowed.ask.clone(),
                job: job.clone_for_hold(),
                tx: Some(tx),
            })),
            target: None,
            basis: standing.then(|| ssh_basis(session, &job.allowed)),
            wait: self.approval_wait,
            deadline: wait,
            #[cfg(test)]
            expire_during_vote: false,
        };
        let config = Arc::clone(&inner.config);
        let protected = pending.protected(&config);
        pending.public_label = !protected;
        inner.pending.insert(id.clone(), pending);
        self.metrics.requested.inc();
        if !prompt.queued()
            && let Some(notifier) = &self.notifier
        {
            let body = if protected {
                "Open the approval page to review the request.".into()
            } else {
                format!("{} wants {}", session.label, push_text(&job.allowed.ask))
            };
            notifier.send(crate::push::Push {
                title: "boopie: approval needed".into(),
                body,
                priority: crate::push::Priority::High,
                click: Some(format!("{}/approvals/{id}", self.origin)),
            });
        }
        drop(inner);
        self.audit(
            "approval_request",
            ssh_audit_fields(&job.session_id, &job.allowed.ask, Some(&id)),
        );
        Ok((
            SshHoldNow {
                deadline: wait,
                approval_id: id,
                rx,
            },
            job,
        ))
    }

    /// Re-run SSH policy on the current config and trust revision.
    pub(crate) fn recheck_ssh(
        &self,
        job: &SignJob,
        route: &str,
        approved: bool,
        signing: bool,
    ) -> Result<Allowed, Stop> {
        let inner = lock(&self.inner);
        if self.require_running(&inner).is_err() {
            drop(inner);
            return Err(deny_stop(403, "releases paused".into()));
        }
        let Some(session) = inner.sessions.get(&job.session_id).cloned() else {
            drop(inner);
            return Err(self.ssh_refused(
                &job.session_id,
                route,
                refuse("session_ended", "the session is not open"),
            ));
        };
        if session.machine_id.is_some() || session.process_bound {
            drop(inner);
            return Err(self.ssh_refused(
                &session.id,
                route,
                refuse(
                    "session_bound",
                    "machine and process-bound sessions cannot list or use SSH keys",
                ),
            ));
        }
        let config = Arc::clone(&inner.config);
        drop(inner);
        let mut allowed = match decide(&config, &session, unix_now(), &job.request) {
            Ok(allowed) => allowed,
            Err(refusal) => return Err(self.ssh_refused(&session.id, route, refusal)),
        };
        self.apply_ssh_policy(&session, &mut allowed);
        if allowed.permission == Permission::Never {
            return Err(self.ssh_refused(
                &session.id,
                route,
                refuse("never", "this signature is no longer allowed"),
            ));
        }
        if signing && !approved && allowed.permission != Permission::Always {
            return Err(self.ssh_refused(
                &session.id,
                route,
                refuse("approval_required", "approval required"),
            ));
        }
        Ok(allowed)
    }

    /// Read the private key and sign. The reply is the signature blob for a
    /// login, or the armored SSHSIG for git.
    pub(super) async fn ssh_signature(
        &self,
        job: &SignJob,
        approved: bool,
        route: &str,
        proof: Option<&super::quorum::Proof>,
    ) -> Result<Value, Stop> {
        if let Some(proof) = proof {
            let inner = lock(&self.inner);
            let invalid = if self.require_running(&inner).is_err() {
                Some("releases paused")
            } else if proof.session_id != job.session_id
                || proof.revision != inner.trust_revision
                || Instant::now() >= proof.deadline
            {
                Some("approval no longer valid")
            } else {
                None
            };
            drop(inner);
            if let Some(message) = invalid {
                return Err(deny_stop(403, message.into()));
            }
        }
        let allowed = self.recheck_ssh(job, route, approved, true)?;
        let key = allowed.key.clone();
        let mut fields = ssh_audit_map(&job.session_id, &allowed.ask);
        let private = match self.ssh_private_key(&key).await {
            Ok(private) => private,
            Err(error) => {
                fields.insert("source".into(), json!(key.source_kind()));
                fields.insert("error".into(), json!(crate::util::scrub_hex_runs(&error)));
                self.audit("credential_unavailable", Value::Object(fields));
                return Err(Stop {
                    status: 502,
                    message: "credential unavailable".into(),
                    retry_after: None,
                    decision: Decision::CredentialUnavailable,
                });
            }
        };
        let signature = {
            let inner = lock(&self.inner);
            if self.require_running(&inner).is_err() {
                return Err(deny_stop(403, "releases paused".into()));
            }
            let session = inner.sessions.get(&job.session_id);
            let Some(guard) = inner.dispatch_guard(session) else {
                return Err(deny_stop(403, "releases paused".into()));
            };
            drop(inner);
            let allowed = self.recheck_ssh(job, route, approved, true)?;
            if guard.revoked() {
                return Err(deny_stop(403, "releases paused".into()));
            }
            let signature = private.sign(&allowed.to_sign);
            drop(guard);
            signature
        };
        drop(private);
        if approved {
            fields.insert("approved".into(), json!(true));
        }
        if let Err(err) = self.audit_required("ssh_sign", Value::Object(fields)) {
            return Err(Stop {
                status: 502,
                message: err.message().into(),
                retry_after: None,
                decision: Decision::UpstreamError,
            });
        }
        let reply = match &allowed.namespace {
            None => serde_json::to_value(SshSignReply {
                signature: STANDARD.encode(&signature),
            }),
            Some(namespace) => serde_json::to_value(GitSignReply {
                signature: ssh::sshsig_armor(&key.public, namespace, &signature),
            }),
        };
        reply.map_err(|_| Stop {
            status: 502,
            message: "cannot encode the signature".into(),
            retry_after: None,
            decision: Decision::UpstreamError,
        })
    }

    async fn ssh_private_key(&self, key: &SshKey) -> Result<PrivateKey, String> {
        match &key.source {
            Source::File(_) => key_from_file(&self.creds, key),
            Source::SecretStore(name) => {
                let Some(store) = &self.secret_store else {
                    return Err("no secret store is configured".into());
                };
                let value = store.fetch(name).await?;
                let private =
                    PrivateKey::parse_openssh(&value).map_err(|e| format!("{name}: {e}"))?;
                drop(value);
                check_public(private, key).map_err(|e| format!("{name}: {e}"))
            }
            Source::OAuth(_) | Source::Mint(_) => Err("SSH keys cannot use that source".into()),
        }
    }

    fn ssh_refused(&self, session_id: &str, route: &str, refusal: Refusal) -> Stop {
        self.audit_throttled(
            "ssh_deny",
            &format!("{session_id}\t{}\t{}", refusal.reason, refusal.message),
            json!({
                "session": session_id,
                "route": route,
                "reason": refusal.reason,
                "message": refusal.message,
            }),
        );
        let decision = if refusal.status == 400 {
            Decision::BadRequest
        } else {
            Decision::Denied
        };
        Stop {
            status: refusal.status,
            message: refusal.message,
            retry_after: None,
            decision,
        }
    }
}

impl SignJob {
    fn clone_for_hold(&self) -> Self {
        Self {
            session_id: self.session_id.clone(),
            request: self.request.clone(),
            allowed: self.allowed.clone(),
        }
    }
}

pub(crate) fn window_target(ask: &SshAsk) -> super::ssh_windows::SshWindowTarget {
    match &ask.target {
        SshTarget::Login {
            host_fingerprint,
            user,
            ..
        } => super::ssh_windows::SshWindowTarget::Login {
            host_fingerprint: host_fingerprint.clone(),
            user: user.clone(),
        },
        SshTarget::Git { repo, .. } => super::ssh_windows::SshWindowTarget::Git { repo: repo.clone() },
    }
}

pub(crate) fn ssh_basis(session: &Session, allowed: &Allowed) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        session.id,
        allowed.key.name,
        allowed.ask.target.host(),
        allowed.ask.target.path(),
        allowed.permission.label(),
        allowed.step_up,
        allowed.two_person
    )
}

fn ssh_audit_map(session: &str, ask: &SshAsk) -> serde_json::Map<String, Value> {
    let mut fields = serde_json::Map::new();
    fields.insert("session".into(), json!(session));
    fields.insert("ssh_key".into(), json!(ask.key));
    fields.insert("fingerprint".into(), json!(ask.key_fingerprint));
    match &ask.target {
        SshTarget::Login {
            host,
            host_fingerprint,
            user,
            via,
        } => {
            fields.insert("ssh_host".into(), json!(host));
            fields.insert("host_fingerprint".into(), json!(host_fingerprint));
            fields.insert("user".into(), json!(user));
            if !via.is_empty() {
                fields.insert("via".into(), json!(via));
            }
        }
        SshTarget::Git {
            repo,
            object,
            author,
            ..
        } => {
            fields.insert("repo".into(), json!(repo));
            fields.insert("object".into(), json!(object));
            fields.insert("author".into(), json!(author));
        }
    }
    fields
}

fn ssh_audit_fields(session: &str, ask: &SshAsk, id: Option<&str>) -> Value {
    let mut fields = ssh_audit_map(session, ask);
    if let Some(id) = id {
        fields.insert("id".into(), json!(id));
    }
    Value::Object(fields)
}

pub(super) fn ssh_eligible(
    config: &TrustConfig,
    sessions: &SessionStore,
    pending: &Pending,
) -> bool {
    let PendingRequest::Ssh(held) = &pending.request else {
        return false;
    };
    let Some(session) = sessions.get(&pending.session_id) else {
        return false;
    };
    if session.machine_id.is_some() || session.process_bound || !session.is_open(unix_now()) {
        return false;
    }
    decide(config, session, unix_now(), &held.job.request).is_ok()
}

/// The push for an approval: what would be signed, by which key, for whom.
pub(crate) fn push_text(ask: &SshAsk) -> String {
    match &ask.target {
        SshTarget::Login {
            host,
            host_fingerprint,
            user,
            ..
        } => format!(
            "to sign in to {host} ({host_fingerprint}){} as {user} with SSH key {} ({})",
            ask.target.via_suffix(),
            ask.key,
            ask.key_fingerprint
        ),
        SshTarget::Git {
            repo,
            object,
            title,
            author,
        } => format!(
            "a git {object} signature for {repo} with SSH key {} ({}): \"{title}\" by {author}",
            ask.key, ask.key_fingerprint
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::Writer;

    pub(crate) fn seed(n: u8) -> PrivateKey {
        PrivateKey::from_seed(&[n; 32])
    }

    fn config(permission: &str) -> TrustConfig {
        let json = format!(
            r#"{{"vaults":[{{"name":"lab","ssh_keys":[
                {{"name":"deploy","value_file":"deploy.key","public_key":"{}",
                  "hosts":[{{"name":"build","host_key":"{}","users":["deploy"],"permission":"{permission}"}}],
                  "repos":[{{"repo":"example.com/team/locked","permission":"never"}},
                           {{"repo":"example.com/team/*","permission":"{permission}"}}]}},
                {{"name":"spare","value_file":"spare.key","public_key":"{}",
                  "repos":[{{"repo":"*","permission":"always"}}]}}
            ]}}]}}"#,
            seed(1).public().line(""),
            seed(2).public().line(""),
            seed(3).public().line("")
        );
        TrustConfig::parse(json.as_bytes()).expect("config")
    }

    fn session(keys: &[&str]) -> Session {
        Session {
            id: "a".repeat(32),
            token_hash: "b".repeat(64),
            machine_id: None,
            process_bound: false,
            spend: None,
            label: "agent".into(),
            started_by: "a@example.com".into(),
            vault: "lab".into(),
            services: Vec::new(),
            ssh_keys: keys.iter().map(|k| k.to_string()).collect(),
            grants: Vec::new(),
            ends_unix: 2_000,
            stopped: false,
            closed_unix: None,
            created_unix: 1_000,
        }
    }

    pub(crate) fn userauth(
        sid: &[u8],
        user: &str,
        key: &PublicKey,
        host: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(sid)
            .u8(50)
            .string(user.as_bytes())
            .string(b"ssh-connection")
            .string(if host.is_some() {
                b"publickey-hostbound-v00@openssh.com".as_slice()
            } else {
                b"publickey".as_slice()
            })
            .bool(true)
            .string(b"ssh-ed25519")
            .string(&key.blob());
        if let Some(host) = host {
            w.string(host);
        }
        w.into_bytes()
    }

    pub(crate) fn bind(host_seed: u8, sid: &[u8], forwarding: bool) -> Bind {
        let host = seed(host_seed);
        Bind {
            host_key: host.public().blob(),
            session_id: sid.to_vec(),
            signature: host.sign(sid),
            forwarding,
        }
    }

    fn login(user: &str, bind: Option<Bind>) -> SshRequest {
        SshRequest::Login {
            key_blob: seed(1).public().blob(),
            data: userauth(b"sid-1", user, &seed(1).public(), None),
            binds: bind.into_iter().collect(),
        }
    }

    fn reason(result: Result<Allowed, Refusal>) -> &'static str {
        result.expect_err("refused").reason
    }

    #[test]
    fn a_bound_login_to_a_listed_host_is_allowed_with_its_permission() {
        let cfg = config("approval");
        let allowed = decide(
            &cfg,
            &session(&["deploy"]),
            1_500,
            &login("deploy", Some(bind(2, b"sid-1", false))),
        )
        .expect("allowed");
        assert_eq!(allowed.permission, Permission::Approval);
        assert_eq!(allowed.namespace, None);
        assert_eq!(
            allowed.ask.target,
            SshTarget::Login {
                host: "build".into(),
                host_fingerprint: seed(2).public().fingerprint(),
                user: "deploy".into(),
                via: Vec::new(),
            }
        );
        let hostbound = SshRequest::Login {
            key_blob: seed(1).public().blob(),
            data: userauth(
                b"sid-1",
                "deploy",
                &seed(1).public(),
                Some(&seed(2).public().blob()),
            ),
            binds: vec![bind(2, b"sid-1", false)],
        };
        assert!(decide(&cfg, &session(&["deploy"]), 1_500, &hostbound).is_ok());
    }

    #[test]
    fn a_login_is_refused_at_each_step() {
        let cfg = config("always");
        let open = session(&["deploy"]);
        let ok_bind = || Some(bind(2, b"sid-1", false));
        assert_eq!(
            reason(decide(
                &cfg,
                &session(&["deploy"]),
                2_000,
                &login("deploy", ok_bind())
            )),
            "session_ended"
        );
        assert_eq!(
            reason(decide(
                &cfg,
                &session(&["spare"]),
                1_500,
                &login("deploy", ok_bind())
            )),
            "key_not_in_session"
        );
        assert_eq!(
            reason(decide(&cfg, &open, 1_500, &login("deploy", None))),
            "no_host_binding"
        );
        assert_eq!(
            reason(decide(
                &cfg,
                &open,
                1_500,
                &login("deploy", Some(bind(2, b"sid-1", true)))
            )),
            "forwarding_hop"
        );
        assert_eq!(
            reason(decide(
                &cfg,
                &open,
                1_500,
                &login("deploy", Some(bind(2, b"sid-2", false)))
            )),
            "session_mismatch"
        );
        let mut forged = bind(2, b"sid-1", false);
        forged.signature = seed(9).sign(b"sid-1");
        assert_eq!(
            reason(decide(&cfg, &open, 1_500, &login("deploy", Some(forged)))),
            "host_unverified"
        );
        assert_eq!(
            reason(decide(
                &cfg,
                &open,
                1_500,
                &login("deploy", Some(bind(4, b"sid-1", false)))
            )),
            "host_not_allowed"
        );
        assert_eq!(
            reason(decide(&cfg, &open, 1_500, &login("root", ok_bind()))),
            "user_not_allowed"
        );
        let wrong_host = SshRequest::Login {
            key_blob: seed(1).public().blob(),
            data: userauth(
                b"sid-1",
                "deploy",
                &seed(1).public(),
                Some(&seed(4).public().blob()),
            ),
            binds: vec![bind(2, b"sid-1", false)],
        };
        assert_eq!(
            reason(decide(&cfg, &open, 1_500, &wrong_host)),
            "session_mismatch"
        );
        let sshsig = SshRequest::Login {
            key_blob: seed(1).public().blob(),
            data: ssh::sshsig_signed_data("git", b"x"),
            binds: vec![bind(2, b"sid-1", false)],
        };
        assert_eq!(reason(decide(&cfg, &open, 1_500, &sshsig)), "use_git_sign");
        let other_key = SshRequest::Login {
            key_blob: seed(1).public().blob(),
            data: userauth(b"sid-1", "deploy", &seed(3).public(), None),
            binds: vec![bind(2, b"sid-1", false)],
        };
        let refusal = decide(&cfg, &open, 1_500, &other_key).expect_err("refused");
        assert_eq!(refusal.status, 400);
        assert_eq!(
            reason(decide(
                &config("never"),
                &open,
                1_500,
                &login("deploy", ok_bind())
            )),
            "never"
        );
    }

    fn git(repo: &str, namespace: &str) -> SshRequest {
        SshRequest::Git {
            key_blob: seed(1).public().blob(),
            namespace: namespace.into(),
            repo: repo.into(),
            payload: b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Agent <agent@example.com> 1700000000 +0000\ncommitter Agent <agent@example.com> 1700000000 +0000\n\nFix the build\n\nLonger text.\n".to_vec(),
        }
    }

    #[test]
    fn a_git_signature_is_decided_by_the_first_matching_repo() {
        let cfg = config("approval");
        let open = session(&["deploy"]);
        let allowed =
            decide(&cfg, &open, 1_500, &git("example.com/team/project", "git")).expect("allowed");
        assert_eq!(allowed.permission, Permission::Approval);
        assert_eq!(allowed.namespace.as_deref(), Some("git"));
        assert_eq!(
            allowed.ask.target,
            SshTarget::Git {
                repo: "example.com/team/project".into(),
                object: "commit".into(),
                title: "Fix the build".into(),
                author: "Agent <agent@example.com>".into(),
            }
        );
        assert!(ssh::is_sshsig(&allowed.to_sign));
        assert_eq!(
            reason(decide(
                &cfg,
                &open,
                1_500,
                &git("example.com/team/locked", "git")
            )),
            "never"
        );
        assert_eq!(
            reason(decide(
                &cfg,
                &open,
                1_500,
                &git("example.com/other/project", "git")
            )),
            "repo_not_allowed"
        );
        let refusal = decide(&cfg, &open, 1_500, &git("example.com/team/project", "file"))
            .expect_err("namespace");
        assert_eq!(refusal.status, 400);
        let refusal = decide(&cfg, &open, 1_500, &git("../etc", "git")).expect_err("repo");
        assert_eq!(refusal.status, 400);
    }

    #[test]
    fn the_git_summary_names_the_object_and_cleans_its_text() {
        let (object, title, author) = git_summary(
            b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\ntagger Release <r@example.com> 1700000000 +0000\n\nv1\x1b[31m red\n",
        );
        assert_eq!(object, "tag");
        assert_eq!(title, "v1 [31m red");
        assert_eq!(author, "Release <r@example.com>");
        let (object, title, author) = git_summary(b"\xff\xfe");
        assert_eq!(
            (object.as_str(), title.as_str(), author.as_str()),
            ("data", "", "")
        );
    }

    #[test]
    fn request_bodies_are_bounded_base64() {
        let body = serde_json::to_vec(&SshSignRequest {
            public_key: STANDARD.encode(seed(1).public().blob()),
            data: STANDARD.encode(b"x"),
            binds: Vec::new(),
        })
        .expect("encode");
        assert!(SshRequest::login_from_json(&body).is_ok());
        assert!(SshRequest::login_from_json(br#"{"public_key":"!","data":""}"#).is_err());
        assert!(SshRequest::login_from_json(br#"{"public_key":"","data":"","extra":1}"#).is_err());
        let huge = serde_json::to_vec(&GitSignRequest {
            public_key: String::new(),
            namespace: "git".into(),
            repo: "example.com/a".into(),
            payload: STANDARD.encode(vec![0u8; MAX_GIT_PAYLOAD + 3]),
        })
        .expect("encode");
        assert!(SshRequest::git_from_json(&huge).is_err());
    }
}
