//! OAuth apps: boopie holds the refresh token and mints access tokens.
//!
//! An approver gives consent once on the admin page (authorization code with
//! PKCE). boopie keeps the refresh token in `oauth.json` in the state
//! directory, mode 0600, and never shows it. An access token is minted when a
//! forward needs one, kept in memory until shortly before it expires, and
//! placed like any other credential. Every use of a refresh token (a refresh,
//! or the code exchange that issues one) is audited, and no token, code,
//! verifier, or client secret is written to the audit log, a push, a page, or
//! an error.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::config::{ClientAuth, OAuthApp, Source, TrustConfig};
use super::{Console, OpError, lock, placement, read_credential};
use crate::push::{Priority, Push};
use crate::secrets::valid_name;
use crate::util::{ct_eq, random_hex, unix_now};

pub const OAUTH_FILE: &str = "oauth.json";
pub const CALLBACK_PATH: &str = "/oauth/callback";
const VERSION: u32 = 1;
const CONSENT_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_CONSENTS: usize = 32;
const MAX_TOKEN: usize = 8192;
const MAX_RESPONSE: usize = 64 * 1024;
const MAX_SCOPE: usize = 2048;
const TOKEN_TIMEOUT: Duration = Duration::from_secs(15);
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(10);
/// An access token whose lifetime the provider did not say is kept this long.
const DEFAULT_LIFETIME: u64 = 300;
const MAX_LIFETIME: u64 = 24 * 3600;
/// A refresh starts this long before the access token expires (or at half
/// its lifetime, when that is sooner).
const REFRESH_AHEAD: u64 = 60;

/// One connected app, as `oauth.json` holds it. Not `Debug`, and the
/// refresh token is wiped when the record is dropped.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGrant {
    app: String,
    /// SHA-256 of the token URL and client id the token was issued to. A
    /// token is never sent to an endpoint or client it was not issued for.
    issuer: String,
    refresh_token: String,
    scope: String,
    connected_by: String,
    connected_unix: u64,
    refreshed_unix: Option<u64>,
}

impl Drop for StoredGrant {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFile {
    version: u32,
    grants: Vec<StoredGrant>,
}

#[derive(Serialize)]
struct GrantFileRef<'a> {
    version: u32,
    grants: &'a [StoredGrant],
}

struct Grants {
    path: PathBuf,
    list: Vec<StoredGrant>,
}

struct Minted {
    token: Zeroizing<String>,
    usable_until: Instant,
    expires_unix: u64,
}

#[derive(Default)]
struct Cache {
    minted: HashMap<String, Minted>,
    /// When a refresh last failed for a reason other than a refused token.
    failed: HashMap<String, Instant>,
    /// When the provider refused an app's refresh token, so it was dropped.
    lost: HashMap<String, u64>,
}

struct Consent {
    app: String,
    email: String,
    verifier: Zeroizing<String>,
    issued: Instant,
}

/// The console's OAuth state: stored refresh tokens, minted access tokens,
/// and consents that have not come back yet.
pub(crate) struct OAuthState {
    grants: Mutex<Grants>,
    cache: Mutex<Cache>,
    /// One per app, so a refresh, a consent, and a disconnect never overlap.
    turns: HashMap<String, tokio::sync::Mutex<()>>,
    consents: Mutex<HashMap<String, Consent>>,
}

/// What the admin page shows about an app. No token, code, or secret.
pub struct OAuthAppView {
    pub name: String,
    pub provider: String,
    pub scopes: Vec<String>,
    pub used_by: Vec<String>,
    pub connection: Option<ConnectionView>,
    /// When the provider refused the refresh token, if it did since the
    /// last consent.
    pub lost_unix: Option<u64>,
}

pub struct ConnectionView {
    pub by: String,
    pub since_unix: u64,
    pub refreshed_unix: Option<u64>,
    pub scope: String,
    pub access_expires_unix: Option<u64>,
}

/// An app whose stored refresh token was dropped at startup, and why.
pub(crate) struct Dropped {
    pub app: String,
    pub reason: &'static str,
}

impl OAuthState {
    pub(crate) fn load(dir: &Path, config: &TrustConfig) -> Result<(Self, Vec<Dropped>), String> {
        let path = dir.join(OAUTH_FILE);
        let mut list = read_grants(&path)?;
        let mut dropped = Vec::new();
        list.retain(|grant| {
            let reason = match config.oauth_app(&grant.app) {
                None => Some("the app is not in the trust config"),
                Some(app) if !ct_eq(grant.issuer.as_bytes(), issuer(app).as_bytes()) => {
                    Some("the app's token URL or client id changed")
                }
                Some(_) => None,
            };
            if let Some(reason) = reason {
                dropped.push(Dropped {
                    app: grant.app.clone(),
                    reason,
                });
            }
            reason.is_none()
        });
        let grants = Grants { path, list };
        if !dropped.is_empty() {
            grants.save()?;
        }
        let turns = config
            .oauth_apps
            .iter()
            .map(|app| (app.name.clone(), tokio::sync::Mutex::new(())))
            .collect();
        Ok((
            Self {
                grants: Mutex::new(grants),
                cache: Mutex::new(Cache::default()),
                turns,
                consents: Mutex::new(HashMap::new()),
            },
            dropped,
        ))
    }

    pub(crate) fn housekeeping(&self) {
        lock(&self.consents).retain(|_, consent| consent.issued.elapsed() < CONSENT_TTL);
    }

    fn remember(&self, app: &str, tokens: &Tokens) {
        let mut cache = lock(&self.cache);
        let ahead = REFRESH_AHEAD.min(tokens.lifetime / 2);
        cache.minted.insert(
            app.to_string(),
            Minted {
                token: tokens.access_token.clone(),
                usable_until: Instant::now() + Duration::from_secs(tokens.lifetime - ahead),
                expires_unix: unix_now().saturating_add(tokens.lifetime),
            },
        );
        cache.failed.remove(app);
        cache.lost.remove(app);
    }

    fn forget(&self, app: &str) {
        let mut cache = lock(&self.cache);
        cache.minted.remove(app);
        cache.failed.remove(app);
    }
}

fn read_grants(path: &Path) -> Result<Vec<StoredGrant>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{OAUTH_FILE}: cannot stat ({})", e.kind())),
    };
    if !meta.is_file() {
        return Err(format!("{OAUTH_FILE}: not a regular file"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{OAUTH_FILE}: must not be readable by group or others (mode {:o})",
            meta.permissions().mode() & 0o777
        ));
    }
    if meta.len() > 1024 * 1024 {
        return Err(format!("{OAUTH_FILE}: larger than 1 MiB"));
    }
    let bytes = Zeroizing::new(
        std::fs::read(path).map_err(|e| format!("{OAUTH_FILE}: cannot read ({})", e.kind()))?,
    );
    let file: GrantFile = serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "{OAUTH_FILE}: not the expected JSON shape (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    if file.version != VERSION {
        return Err(format!(
            "{OAUTH_FILE}: version {} is not {VERSION}",
            file.version
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for grant in &file.grants {
        if !valid_name(&grant.app) || !seen.insert(grant.app.clone()) {
            return Err(format!(
                "{OAUTH_FILE}: an app name is not valid or is listed twice"
            ));
        }
        if check_token(&grant.refresh_token).is_err()
            || !valid_scope(&grant.scope)
            || grant.connected_by.len() > 254
            || grant.connected_by.chars().any(char::is_control)
            || grant.issuer.len() != 64
        {
            return Err(format!("{OAUTH_FILE}: app {} is damaged", grant.app));
        }
    }
    Ok(file.grants)
}

impl Grants {
    fn get(&self, app: &str) -> Option<&StoredGrant> {
        self.list.iter().find(|grant| grant.app == app)
    }

    fn refresh_token(&self, app: &str) -> Option<Zeroizing<String>> {
        self.get(app)
            .map(|grant| Zeroizing::new(grant.refresh_token.clone()))
    }

    fn save(&self) -> Result<(), String> {
        let file = GrantFileRef {
            version: VERSION,
            grants: &self.list,
        };
        let mut bytes = Zeroizing::new(
            serde_json::to_vec_pretty(&file).map_err(|_| format!("{OAUTH_FILE}: cannot encode"))?,
        );
        bytes.push(b'\n');
        let tmp = self.path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        };
        write().map_err(|e| format!("{OAUTH_FILE}: cannot write ({})", e.kind()))
    }

    /// Stores a new consent. Returns whether it replaced an older one. On a
    /// failed write, the older one is kept.
    fn connect(
        &mut self,
        app: &OAuthApp,
        refresh_token: &str,
        scope: &str,
        by: &str,
        now: u64,
    ) -> Result<bool, String> {
        let at = self.list.iter().position(|grant| grant.app == app.name);
        let previous = at.map(|i| self.list.remove(i));
        self.list.push(StoredGrant {
            app: app.name.clone(),
            issuer: issuer(app),
            refresh_token: refresh_token.to_string(),
            scope: scope.to_string(),
            connected_by: by.to_string(),
            connected_unix: now,
            refreshed_unix: None,
        });
        match self.save() {
            Ok(()) => Ok(previous.is_some()),
            Err(err) => {
                self.list.pop();
                if let Some(previous) = previous {
                    self.list.push(previous);
                }
                Err(err)
            }
        }
    }

    /// A refresh worked. A rotated refresh token replaces the stored one in
    /// memory even when the write fails, since it is now the one that works.
    fn refreshed(&mut self, app: &str, rotated: Option<&str>, now: u64) -> Result<(), String> {
        let Some(grant) = self.list.iter_mut().find(|grant| grant.app == app) else {
            return Ok(());
        };
        grant.refreshed_unix = Some(now);
        if let Some(token) = rotated {
            grant.refresh_token.zeroize();
            grant.refresh_token = token.to_string();
        }
        self.save()
    }

    /// Returns whether a token was stored. On a failed write it is kept,
    /// unless `refused`: a token the provider refused is never sent again,
    /// so it leaves memory even when the file still holds it.
    fn remove(&mut self, app: &str, refused: bool) -> Result<bool, String> {
        let Some(at) = self.list.iter().position(|grant| grant.app == app) else {
            return Ok(false);
        };
        let removed = self.list.remove(at);
        match self.save() {
            Ok(()) => Ok(true),
            Err(err) => {
                if !refused {
                    self.list.insert(at, removed);
                }
                Err(err)
            }
        }
    }
}

/// The binding between a stored token and the app it was issued to.
fn issuer(app: &OAuthApp) -> String {
    let mut hasher = Sha256::new();
    hasher.update(app.token_url.as_bytes());
    hasher.update(b"\n");
    hasher.update(app.client_id.as_bytes());
    hex::encode(hasher.finalize())
}

impl Console {
    /// The redirect URI every app registers with its provider.
    pub fn oauth_redirect_uri(&self) -> String {
        format!("{}{CALLBACK_PATH}", self.origin)
    }

    pub fn oauth_apps(&self) -> Vec<OAuthAppView> {
        let grants = lock(&self.oauth.grants);
        let cache = lock(&self.oauth.cache);
        self.config
            .oauth_apps
            .iter()
            .map(|app| {
                let used_by = self
                    .config
                    .vaults
                    .iter()
                    .flat_map(|vault| {
                        vault
                            .services
                            .iter()
                            .filter(|service| {
                                matches!(&service.credential.source, Source::OAuth(name) if *name == app.name)
                            })
                            .map(move |service| format!("{}/{}", vault.name, service.name))
                    })
                    .collect();
                let connection = grants.get(&app.name).map(|grant| ConnectionView {
                    by: grant.connected_by.clone(),
                    since_unix: grant.connected_unix,
                    refreshed_unix: grant.refreshed_unix,
                    scope: grant.scope.clone(),
                    access_expires_unix: cache
                        .minted
                        .get(&app.name)
                        .map(|minted| minted.expires_unix),
                });
                OAuthAppView {
                    name: app.name.clone(),
                    provider: provider_host(&app.authorize_url),
                    scopes: app.scopes.clone(),
                    used_by,
                    connection,
                    lost_unix: cache.lost.get(&app.name).copied(),
                }
            })
            .collect()
    }

    /// Starts a consent for `app` and returns the provider's consent link.
    /// The link carries a single-use state bound to this approver and app,
    /// and a PKCE challenge whose verifier never leaves boopie.
    pub fn start_oauth_consent(&self, name: &str, by: &str) -> Result<String, OpError> {
        let app = self
            .config
            .oauth_app(name)
            .ok_or_else(|| OpError::invalid("Unknown OAuth app."))?;
        let verifier = Zeroizing::new(random_hex(32));
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));
        let state = random_hex(32);
        let mut url = reqwest::Url::parse(&app.authorize_url)
            .map_err(|_| OpError::failed("The authorize URL does not parse."))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("response_type", "code");
            query.append_pair("client_id", &app.client_id);
            query.append_pair("redirect_uri", &self.oauth_redirect_uri());
            if !app.scopes.is_empty() {
                query.append_pair("scope", &app.scopes.join(" "));
            }
            query.append_pair("state", &state);
            query.append_pair("code_challenge", &challenge);
            query.append_pair("code_challenge_method", "S256");
            for (key, value) in &app.authorize_params {
                query.append_pair(key, value);
            }
        }
        {
            let mut consents = lock(&self.oauth.consents);
            consents.retain(|_, consent| consent.issued.elapsed() < CONSENT_TTL);
            if consents.len() >= MAX_CONSENTS
                && let Some(oldest) = consents
                    .iter()
                    .min_by_key(|(_, consent)| consent.issued)
                    .map(|(key, _)| key.clone())
            {
                consents.remove(&oldest);
            }
            consents.insert(
                state,
                Consent {
                    app: app.name.clone(),
                    email: by.to_string(),
                    verifier,
                    issued: Instant::now(),
                },
            );
        }
        self.audit("oauth_consent_start", json!({"app": app.name, "by": by}));
        Ok(url.into())
    }

    /// The provider sent the approver back. On success the refresh token is
    /// stored and the app's name is returned.
    pub async fn finish_oauth_consent(
        &self,
        by: &str,
        state: Option<&str>,
        code: Option<&str>,
        error: Option<&str>,
    ) -> Result<String, OpError> {
        const EXPIRED: &str =
            "This consent has expired or was already used. Start again from the OAuth apps page.";
        let state = state
            .filter(|state| valid_state(state))
            .ok_or_else(|| OpError::invalid(EXPIRED))?;
        let consent = lock(&self.oauth.consents)
            .remove(state)
            .ok_or_else(|| OpError::invalid(EXPIRED))?;
        if !ct_eq(consent.email.as_bytes(), by.as_bytes())
            || consent.issued.elapsed() >= CONSENT_TTL
        {
            return Err(OpError::invalid(EXPIRED));
        }
        let app = self
            .config
            .oauth_app(&consent.app)
            .ok_or_else(|| OpError::invalid("Unknown OAuth app."))?;
        let failed = |error: &str| {
            self.audit(
                "oauth_connect",
                json!({"app": app.name, "by": by, "outcome": "failed", "error": error}),
            );
        };
        if let Some(error) = error {
            let error = clean_code(error);
            self.audit(
                "oauth_connect",
                json!({"app": app.name, "by": by, "outcome": "refused", "error": error}),
            );
            return Err(OpError::invalid(format!(
                "The provider did not give consent ({error})."
            )));
        }
        let Some(code) = code.filter(|code| valid_code(code)) else {
            failed("no_code");
            return Err(OpError::invalid("The provider sent no usable code."));
        };
        let turn = self.oauth_turn(&app.name).map_err(OpError::failed)?;
        let _turn = turn.lock().await;
        let secret = match self.client_secret(app).await {
            Ok(secret) => secret,
            Err(_) => {
                failed("client_secret_unavailable");
                return Err(OpError::failed("The client secret is not available."));
            }
        };
        let redirect_uri = self.oauth_redirect_uri();
        let grant = TokenGrant::Code {
            code,
            verifier: &consent.verifier,
            redirect_uri: &redirect_uri,
        };
        let tokens = match token_request(self.http(), app, secret.as_deref(), grant).await {
            Ok(tokens) => tokens,
            Err(err) => {
                failed(err.code());
                return Err(OpError::failed(format!(
                    "The token endpoint did not issue tokens ({}).",
                    err.code()
                )));
            }
        };
        let Some(refresh_token) = tokens.refresh_token.as_ref() else {
            failed("no_refresh_token");
            return Err(OpError::invalid(
                "The provider sent no refresh token. Ask it for offline access (see authorize_params), then connect again.",
            ));
        };
        let scope = tokens.scope.clone().unwrap_or_else(|| app.scopes.join(" "));
        let replaced =
            match lock(&self.oauth.grants).connect(app, refresh_token, &scope, by, unix_now()) {
                Ok(replaced) => replaced,
                Err(_) => {
                    failed("cannot_save");
                    return Err(OpError::failed("The refresh token could not be saved."));
                }
            };
        self.oauth.remember(&app.name, &tokens);
        self.audit(
            "oauth_connect",
            json!({
                "app": app.name,
                "by": by,
                "outcome": "connected",
                "scope": scope,
                "replaced": replaced,
            }),
        );
        Ok(app.name.clone())
    }

    /// Forgets the stored refresh token and any minted access token.
    pub async fn disconnect_oauth(&self, name: &str, by: &str) -> Result<(), OpError> {
        if self.config.oauth_app(name).is_none() {
            return Err(OpError::invalid("Unknown OAuth app."));
        }
        let turn = self.oauth_turn(name).map_err(OpError::failed)?;
        let _turn = turn.lock().await;
        let had_token = lock(&self.oauth.grants)
            .remove(name, false)
            .map_err(|_| OpError::failed("The refresh token could not be removed."))?;
        self.oauth.forget(name);
        lock(&self.oauth.cache).lost.remove(name);
        self.audit(
            "oauth_disconnect",
            json!({"app": name, "by": by, "reason": "the approver disconnected it", "had_token": had_token}),
        );
        Ok(())
    }

    /// An access token for one forward: the one in memory while it has more
    /// than a minute left, otherwise a new one from the refresh token. The
    /// error never includes a token or the client secret.
    pub(crate) async fn oauth_access(&self, name: &str) -> Result<Zeroizing<String>, String> {
        let app = self
            .config
            .oauth_app(name)
            .ok_or_else(|| "no such OAuth app".to_string())?;
        let turn = self.oauth_turn(name)?;
        let _turn = turn.lock().await;
        {
            let cache = lock(&self.oauth.cache);
            if let Some(minted) = cache.minted.get(name)
                && minted.usable_until > Instant::now()
            {
                return Ok(minted.token.clone());
            }
            if cache
                .failed
                .get(name)
                .is_some_and(|at| at.elapsed() < RETRY_AFTER_FAILURE)
            {
                return Err("the last token refresh failed; boopie tries again shortly".into());
            }
        }
        let Some(refresh_token) = lock(&self.oauth.grants).refresh_token(name) else {
            return Err("the OAuth app is not connected; give consent on the admin page".into());
        };
        let secret = match self.client_secret(app).await {
            Ok(secret) => secret,
            Err(err) => {
                lock(&self.oauth.cache)
                    .failed
                    .insert(name.to_string(), Instant::now());
                return Err(format!("client secret: {err}"));
            }
        };
        let grant = TokenGrant::Refresh(&refresh_token);
        match token_request(self.http(), app, secret.as_deref(), grant).await {
            Ok(tokens) => {
                let rotated = tokens.refresh_token.is_some();
                let saved = lock(&self.oauth.grants).refreshed(
                    name,
                    tokens.refresh_token.as_ref().map(|token| token.as_str()),
                    unix_now(),
                );
                if let Err(err) = &saved {
                    eprintln!("boopie oauth: {name}: {err}");
                }
                self.oauth.remember(name, &tokens);
                self.audit(
                    "oauth_refresh",
                    json!({
                        "app": name,
                        "outcome": "ok",
                        "rotated": rotated,
                        "expires_in": tokens.lifetime,
                        "saved": saved.is_ok(),
                    }),
                );
                Ok(tokens.access_token.clone())
            }
            Err(TokenError::Refused(code)) if code == "invalid_grant" => {
                let removed = lock(&self.oauth.grants).remove(name, true);
                if let Err(err) = &removed {
                    eprintln!("boopie oauth: {name}: {err}");
                }
                self.oauth.forget(name);
                lock(&self.oauth.cache)
                    .lost
                    .insert(name.to_string(), unix_now());
                self.audit(
                    "oauth_refresh",
                    json!({"app": name, "outcome": "refused", "error": code}),
                );
                self.audit(
                    "oauth_disconnect",
                    json!({
                        "app": name,
                        "by": "",
                        "reason": "the provider refused the refresh token",
                        "had_token": true,
                        "saved": removed.is_ok(),
                    }),
                );
                if let Some(notifier) = &self.notifier {
                    notifier.send(Push {
                        title: "boopie: OAuth consent needed".into(),
                        body: format!(
                            "The provider refused the refresh token for {name}. Connect it again on the admin page."
                        ),
                        priority: Priority::High,
                        click: Some(format!("{}/oauth", self.origin)),
                    });
                }
                Err("the provider refused the refresh token; give consent again".into())
            }
            Err(err) => {
                lock(&self.oauth.cache)
                    .failed
                    .insert(name.to_string(), Instant::now());
                self.audit(
                    "oauth_refresh",
                    json!({"app": name, "outcome": "failed", "error": err.code()}),
                );
                Err(format!(
                    "the token endpoint did not issue a token ({})",
                    err.code()
                ))
            }
        }
    }

    /// Drops the minted access token, so the next forward refreshes.
    #[cfg(test)]
    pub(crate) fn expire_oauth_access(&self, name: &str) {
        lock(&self.oauth.cache).minted.remove(name);
    }

    fn oauth_turn(&self, name: &str) -> Result<&tokio::sync::Mutex<()>, String> {
        self.oauth
            .turns
            .get(name)
            .ok_or_else(|| "no such OAuth app".to_string())
    }

    async fn client_secret(&self, app: &OAuthApp) -> Result<Option<Zeroizing<String>>, String> {
        match &app.client_secret {
            None => Ok(None),
            Some(Source::File(name)) => read_credential(&self.creds, name).map(Some),
            Some(Source::SecretStore(name)) => {
                let Some(store) = &self.secret_store else {
                    return Err("no secret store is configured".into());
                };
                let value = store.fetch(name).await?;
                placement::check_value(value)
                    .map(Some)
                    .map_err(str::to_string)
            }
            Some(Source::OAuth(_)) => Err("a client secret cannot come from an OAuth app".into()),
        }
    }
}

enum TokenGrant<'a> {
    Code {
        code: &'a str,
        verifier: &'a str,
        redirect_uri: &'a str,
    },
    Refresh(&'a str),
}

struct Tokens {
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    lifetime: u64,
    scope: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum TokenError {
    /// The provider answered with an OAuth error code, such as
    /// `invalid_grant`.
    Refused(String),
    /// No usable answer. The tag is safe to log.
    Failed(&'static str),
}

impl TokenError {
    fn code(&self) -> &str {
        match self {
            Self::Refused(code) => code,
            Self::Failed(tag) => tag,
        }
    }
}

/// The token endpoint's answer. Fields boopie does not use, such as an ID
/// token, are skipped by the parser and not kept.
#[derive(Deserialize, Default)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<serde_json::Value>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

impl Drop for TokenResponse {
    fn drop(&mut self) {
        if let Some(token) = &mut self.access_token {
            token.zeroize();
        }
        if let Some(token) = &mut self.refresh_token {
            token.zeroize();
        }
    }
}

async fn token_request(
    http: &reqwest::Client,
    app: &OAuthApp,
    secret: Option<&String>,
    grant: TokenGrant<'_>,
) -> Result<Tokens, TokenError> {
    let mut form = Zeroizing::new(String::with_capacity(1024));
    match grant {
        TokenGrant::Code {
            code,
            verifier,
            redirect_uri,
        } => {
            form_pair(&mut form, "grant_type", "authorization_code");
            form_pair(&mut form, "code", code);
            form_pair(&mut form, "redirect_uri", redirect_uri);
            form_pair(&mut form, "code_verifier", verifier);
        }
        TokenGrant::Refresh(token) => {
            form_pair(&mut form, "grant_type", "refresh_token");
            form_pair(&mut form, "refresh_token", token);
        }
    }
    let mut builder = http
        .post(&app.token_url)
        .timeout(TOKEN_TIMEOUT)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .header(ACCEPT, HeaderValue::from_static("application/json"));
    match (app.client_auth, secret) {
        (ClientAuth::Basic, Some(secret)) => {
            builder = builder.header(AUTHORIZATION, basic_auth(&app.client_id, secret)?);
        }
        (ClientAuth::Post, Some(secret)) => {
            form_pair(&mut form, "client_id", &app.client_id);
            form_pair(&mut form, "client_secret", secret);
        }
        (ClientAuth::Public, _) => form_pair(&mut form, "client_id", &app.client_id),
        (ClientAuth::Basic | ClientAuth::Post, None) => {
            return Err(TokenError::Failed("no_client_secret"));
        }
    }
    let mut response = builder
        .body(form.as_bytes().to_vec())
        .send()
        .await
        .map_err(|_| TokenError::Failed("no_answer"))?;
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE as u64)
    {
        return Err(TokenError::Failed("too_large"));
    }
    let status = response.status();
    // Sized once, so the buffer that held tokens is never reallocated and
    // left behind unwiped.
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE));
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > MAX_RESPONSE {
                    return Err(TokenError::Failed("too_large"));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err(TokenError::Failed("no_answer")),
        }
    }
    parse_token_response(status.as_u16(), &body)
}

fn parse_token_response(status: u16, body: &[u8]) -> Result<Tokens, TokenError> {
    let unusable = || {
        if (200..300).contains(&status) {
            TokenError::Failed("not_json")
        } else if (400..500).contains(&status) {
            TokenError::Failed("refused")
        } else {
            TokenError::Failed("server_error")
        }
    };
    let mut parsed: TokenResponse = serde_json::from_slice(body).map_err(|_| unusable())?;
    if let Some(code) = parsed.error.as_deref() {
        return Err(TokenError::Refused(clean_code(code)));
    }
    if !(200..300).contains(&status) {
        return Err(unusable());
    }
    let access_token = Zeroizing::new(
        parsed
            .access_token
            .take()
            .ok_or(TokenError::Failed("no_access_token"))?,
    );
    check_token(&access_token).map_err(|()| TokenError::Failed("bad_token"))?;
    if parsed
        .token_type
        .as_deref()
        .is_some_and(|kind| !kind.eq_ignore_ascii_case("bearer"))
    {
        return Err(TokenError::Failed("not_bearer"));
    }
    let refresh_token = match parsed.refresh_token.take() {
        Some(token) => {
            let token = Zeroizing::new(token);
            check_token(&token).map_err(|()| TokenError::Failed("bad_token"))?;
            Some(token)
        }
        None => None,
    };
    let lifetime = match &parsed.expires_in {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
    .map_or(DEFAULT_LIFETIME, |secs| secs.clamp(1, MAX_LIFETIME));
    let scope = parsed.scope.take().filter(|scope| valid_scope(scope));
    Ok(Tokens {
        access_token,
        refresh_token,
        lifetime,
        scope,
    })
}

/// `Authorization: Basic` of the form-encoded client id and secret
/// (RFC 6749, section 2.3.1), marked sensitive.
fn basic_auth(client_id: &str, secret: &str) -> Result<HeaderValue, TokenError> {
    let mut pair = Zeroizing::new(String::with_capacity(
        client_id.len() + secret.len() * 3 + 1,
    ));
    form_encode_into(&mut pair, client_id);
    pair.push(':');
    form_encode_into(&mut pair, secret);
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(pair.as_bytes()));
    let text = Zeroizing::new(format!("Basic {}", encoded.as_str()));
    let mut value =
        HeaderValue::from_str(&text).map_err(|_| TokenError::Failed("bad_client_secret"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn form_pair(out: &mut String, key: &str, value: &str) {
    if !out.is_empty() {
        out.push('&');
    }
    form_encode_into(out, key);
    out.push('=');
    form_encode_into(out, value);
}

/// Unreserved characters stay; every other byte is `%XX`.
fn form_encode_into(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
    }
}

/// A token: 1 to 8192 visible ASCII characters, no spaces.
fn check_token(token: &str) -> Result<(), ()> {
    if token.is_empty()
        || token.len() > MAX_TOKEN
        || !token.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(());
    }
    Ok(())
}

fn valid_scope(scope: &str) -> bool {
    scope.len() <= MAX_SCOPE && scope.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn valid_state(state: &str) -> bool {
    state.len() == 64
        && state
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_code(code: &str) -> bool {
    !code.is_empty() && code.len() <= 2048 && code.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// An OAuth error code as the audit log and the page may show it: lowercase
/// letters, digits, and `_`, or `unknown`.
fn clean_code(code: &str) -> String {
    if !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        code.to_string()
    } else {
        "unknown".into()
    }
}

/// `host[:port]` of a URL that already parsed when the config loaded.
fn provider_host(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|url| {
            let host = url.host_str()?.to_string();
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
