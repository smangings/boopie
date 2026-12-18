//! OAuth apps: boopie holds the refresh token and mints access tokens.
//!
//! An approver gives consent once on the admin page (authorization code with
//! PKCE). boopie encrypts the refresh token in `oauth.json` in the state
//! directory, mode 0600, and never shows it. An access token is minted when a
//! forward needs one, kept in memory until shortly before it expires, and
//! sent in a header, never in the URL. Every use of a refresh token (a refresh,
//! or the code exchange that issues one) is audited, and no token, code,
//! verifier, or client secret is written to the audit log, a push, a page, or
//! an error.

use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::time::Instant;

use base64::Engine as _;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::config::{ClientAuth, OAuthApp, Source, TrustConfig};
use super::{Console, OpError, lock, placement, read_credential};
use crate::push::{Priority, Push};
use crate::util::{ct_eq, random_hex, unix_now};

mod store;

const OAUTH_FILE: &str = "oauth.json";
const CONSENT_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_CONSENTS: usize = 32;
const MAX_TOKEN: usize = 8192;
const MAX_RESPONSE: usize = 64 * 1024;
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
    /// Bind the grant to the configured issuer, client and token endpoint.
    binding: String,
    refresh_token: String,
    scopes: GrantedScopes,
    connected_by: String,
    connected_unix: u64,
    refreshed_unix: Option<u64>,
}

impl Drop for StoredGrant {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
    }
}

/// A provider can echo credentials in arbitrary fields. Only display and
/// audit names from the trust file, never untrusted scope text.
#[derive(Serialize, Deserialize)]
struct GrantedScopes {
    known: String,
    extra: bool,
}

impl GrantedScopes {
    fn new(app: &OAuthApp, response: Option<&str>) -> Self {
        let Some(response) = response else {
            return Self {
                known: app.scopes.join(" "),
                extra: false,
            };
        };
        let mut known = Vec::new();
        let mut extra = false;
        for item in response.split_ascii_whitespace() {
            if app.scopes.iter().any(|s| s == item) {
                if !known.contains(&item) {
                    known.push(item);
                }
            } else {
                extra = true;
            }
        }
        Self {
            known: known.join(" "),
            extra,
        }
    }
}

struct Grants {
    store: Option<store::Store>,
    list: Vec<StoredGrant>,
    // Only in memory: a rotated token not yet in the encrypted snapshot.
    unsaved: HashSet<String>,
}

struct Minted {
    token: Arc<Zeroizing<String>>,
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
    /// One per app binding. Reload retires the turn on a binding change,
    /// so even changing away and back cannot revive an in-flight exchange.
    turns: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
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
    pub extra_scopes: bool,
    pub unsaved: bool,
    pub access_expires_unix: Option<u64>,
}

/// An app whose stored refresh token was dropped at startup, and why.
pub(crate) struct Dropped {
    pub app: String,
    pub by: String,
    pub reason: &'static str,
}

impl OAuthState {
    /// Called under the reload lock. Retire in-flight exchanges as well as
    /// pending consent links and cached tokens, without deleting connections.
    pub(super) fn pause(&self) {
        lock(&self.turns).clear();
        lock(&self.consents).clear();
        lock(&self.cache).minted.clear();
    }

    pub(crate) fn load(
        dir: OwnedFd,
        creds: &Path,
        config: &TrustConfig,
    ) -> Result<(Self, Vec<Dropped>), String> {
        let (store, mut list) = store::Store::load(dir, creds, !config.oauth_apps.is_empty())?;
        let dropped = drop_stale(&mut list, config);
        let grants = Grants {
            store,
            list,
            unsaved: HashSet::new(),
        };
        if !dropped.is_empty() {
            grants.write_snapshot()?;
        }
        let turns = Mutex::new(
            config
                .oauth_apps
                .iter()
                .map(|app| (app.name.clone(), Arc::new(tokio::sync::Mutex::new(()))))
                .collect(),
        );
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
        let lifetime = Duration::from_secs(tokens.lifetime);
        let ahead = Duration::from_secs(REFRESH_AHEAD).min(lifetime / 2);
        cache.minted.insert(
            app.to_string(),
            Minted {
                token: tokens.access_token.clone(),
                usable_until: Instant::now() + (lifetime - ahead),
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

impl Grants {
    fn get(&self, app: &str) -> Option<&StoredGrant> {
        self.list.iter().find(|grant| grant.app == app)
    }

    /// The stored refresh token, only while it is bound to `app` as the
    /// config now describes it. A reload that changed the app's issuer,
    /// token URL or client id must not send the old token anywhere.
    fn refresh_token(&self, app: &OAuthApp) -> Option<Zeroizing<String>> {
        self.get(&app.name)
            .filter(|grant| grant.binding == binding(app))
            .map(|grant| Zeroizing::new(grant.refresh_token.clone()))
    }

    fn write_snapshot(&self) -> Result<(), String> {
        self.store
            .as_ref()
            .ok_or("OAuth store unavailable")?
            .save(&self.list)
    }

    /// Any successful write persists all apps together. Clear warnings under
    /// the same lock as the write, including when another app caused it.
    fn save(&mut self, console: &Console) -> Result<(), String> {
        self.write_snapshot()?;
        for app in self.unsaved.drain() {
            let outcome = if self.list.iter().any(|grant| grant.app == app) {
                "saved"
            } else {
                "removed"
            };
            console.audit("oauth_save", json!({"app": app, "outcome": outcome}));
        }
        Ok(())
    }

    /// Stores a new consent. Returns whether it replaced an older one. On a
    /// failed write, the older one is kept.
    fn connect(
        &mut self,
        app: &OAuthApp,
        refresh_token: &str,
        scopes: GrantedScopes,
        by: &str,
        console: &Console,
    ) -> Result<bool, String> {
        let at = self.list.iter().position(|grant| grant.app == app.name);
        let previous = at.map(|i| self.list.remove(i));
        self.list.push(StoredGrant {
            app: app.name.clone(),
            binding: binding(app),
            refresh_token: refresh_token.to_string(),
            scopes,
            connected_by: by.to_string(),
            connected_unix: unix_now(),
            refreshed_unix: None,
        });
        match self.save(console) {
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
    fn refreshed(
        &mut self,
        app: &str,
        rotated: Option<&str>,
        scopes: Option<GrantedScopes>,
        console: &Console,
    ) -> Result<(), String> {
        let Some(grant) = self.list.iter_mut().find(|grant| grant.app == app) else {
            return Ok(());
        };
        grant.refreshed_unix = Some(unix_now());
        if let Some(scopes) = scopes {
            grant.scopes = scopes;
        }
        if let Some(token) = rotated {
            grant.refresh_token.zeroize();
            grant.refresh_token = token.to_string();
        }
        let saved = self.save(console);
        if saved.is_err() && rotated.is_some() && self.unsaved.insert(app.to_owned()) {
            console.audit("oauth_save", json!({"app": app, "outcome": "unsaved"}));
            if let Some(notifier) = &console.notifier {
                notifier.send(Push {
                    title: "boopie: OAuth token not saved".into(),
                    body: format!("The rotated refresh token for {app} is only in memory. Check state storage before restarting."),
                    priority: Priority::High,
                    click: Some(format!("{}/oauth", console.origin)),
                });
            }
        }
        saved
    }

    /// Returns whether a token was stored. On a failed write it is kept,
    /// unless `refused`: a token the provider refused is never sent again,
    /// so it leaves memory even when the file still holds it.
    fn remove(&mut self, app: &str, refused: bool, console: &Console) -> Result<bool, String> {
        let Some(at) = self.list.iter().position(|grant| grant.app == app) else {
            return Ok(false);
        };
        let removed = self.list.remove(at);
        match self.save(console) {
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

/// Removes the grants whose app is gone or no longer matches its binding.
fn drop_stale(list: &mut Vec<StoredGrant>, config: &TrustConfig) -> Vec<Dropped> {
    let mut dropped = Vec::new();
    list.retain(|grant| {
        let reason = match config.oauth_app(&grant.app) {
            None => Some("the app is not in the trust config"),
            Some(app) if grant.binding != binding(app) => {
                Some("the app's issuer, token URL or client id changed")
            }
            Some(_) => None,
        };
        if let Some(reason) = reason {
            dropped.push(Dropped {
                app: grant.app.clone(),
                by: grant.connected_by.clone(),
                reason,
            });
        }
        reason.is_none()
    });
    dropped
}

/// The binding between a stored token and the app it was issued to.
fn binding(app: &OAuthApp) -> String {
    let mut hasher = Sha256::new();
    hasher.update(app.issuer.as_deref().unwrap_or_default());
    hasher.update(b"\n");
    hasher.update(app.token_url.as_bytes());
    hasher.update(b"\n");
    hasher.update(app.client_id.as_bytes());
    hex::encode(hasher.finalize())
}

impl Console {
    pub fn oauth_redirect_uri(&self, name: &str) -> String {
        format!("{}/oauth/{name}/callback", self.origin)
    }

    pub(super) fn notify_oauth(&self, body: String) {
        if let Some(notifier) = &self.notifier {
            notifier.send(Push {
                title: "boopie: OAuth connection changed".into(),
                body,
                priority: Priority::High,
                click: Some(format!("{}/oauth", self.origin)),
            });
        }
    }

    pub fn oauth_apps(&self) -> Vec<OAuthAppView> {
        let config = self.config();
        let grants = lock(&self.oauth.grants);
        let cache = lock(&self.oauth.cache);
        config
            .oauth_apps
            .iter()
            .map(|app| {
                let used_by = config
                    .vaults
                    .iter()
                    .flat_map(|vault| {
                        vault
                            .services
                            .iter()
                            .filter(|service| {
                                matches!(
                                    service.credential().map(|c| &c.source),
                                    Some(Source::OAuth(name)) if *name == app.name
                                )
                            })
                            .map(move |service| format!("{}/{}", vault.name, service.name))
                    })
                    .collect();
                let connection = grants.get(&app.name).map(|grant| ConnectionView {
                    by: grant.connected_by.clone(),
                    since_unix: grant.connected_unix,
                    refreshed_unix: grant.refreshed_unix,
                    scope: grant.scopes.known.clone(),
                    extra_scopes: grant.scopes.extra,
                    unsaved: grants.unsaved.contains(&app.name),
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
        let _reload = lock(&self.reload_lock);
        self.require_running(&lock(&self.inner))?;
        let config = self.config();
        let app = config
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
            query.append_pair("redirect_uri", &self.oauth_redirect_uri(name));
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
        name: &str,
        by: &str,
        iss: Option<&str>,
        state: Option<&str>,
        code: Option<&str>,
        error: Option<&str>,
    ) -> Result<String, OpError> {
        const EXPIRED: &str =
            "This consent has expired or was already used. Start again from the OAuth apps page.";
        let state = state
            .filter(|state| valid_state(state))
            .ok_or_else(|| OpError::invalid(EXPIRED))?;
        // Disconnect cancels outstanding links under this same lock. Do not
        // take a state out of the map and then wait behind a disconnect.
        let turn = self
            .oauth_turn(name)
            .map_err(|_| OpError::invalid(EXPIRED))?;
        let _turn = turn.lock().await;
        let (config, consent) = {
            let _reload = self
                .current_turn(name, &turn)
                .map_err(|_| OpError::invalid(EXPIRED))?;
            let consent = lock(&self.oauth.consents)
                .remove(state)
                .ok_or_else(|| OpError::invalid(EXPIRED))?;
            (self.config(), consent)
        };
        if consent.app != name
            || !ct_eq(consent.email.as_bytes(), by.as_bytes())
            || consent.issued.elapsed() >= CONSENT_TTL
        {
            return Err(OpError::invalid(EXPIRED));
        }
        let app = config
            .oauth_app(&consent.app)
            .ok_or_else(|| OpError::invalid("Unknown OAuth app."))?;
        let failed = |error: &str| {
            self.audit(
                "oauth_connect",
                json!({"app": app.name, "by": by, "outcome": "failed", "error": error}),
            );
        };
        if app.issuer.is_some() && app.issuer.as_deref() != iss {
            failed("issuer_mismatch");
            return Err(OpError::invalid("The consent issuer did not match."));
        }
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
        let secret = match self.client_secret(app).await {
            Ok(secret) => secret,
            Err(_) => {
                failed("client_secret_unavailable");
                return Err(OpError::failed("The client secret is not available."));
            }
        };
        let redirect_uri = self.oauth_redirect_uri(name);
        let grant = TokenGrant::Code {
            code,
            verifier: &consent.verifier,
            redirect_uri: &redirect_uri,
        };
        #[cfg(test)]
        self.before_dispatch().await;
        let permit = self
            .exchange_permit(name, &turn, None)
            .map_err(|_| OpError::invalid(EXPIRED))?;
        let tokens = match token_request(self.http(), app, secret.as_deref(), grant, permit).await {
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
        let scopes = GrantedScopes::new(app, tokens.scope.as_deref());
        let scope = scopes.known.clone();
        let extra = scopes.extra;
        let _reload = self.current_turn(name, &turn).map_err(|_| {
            failed("app_changed");
            OpError::invalid(EXPIRED)
        })?;
        let replaced = match lock(&self.oauth.grants).connect(app, refresh_token, scopes, by, self)
        {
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
                "extra_scopes": extra,
                // An unpinned issuer is attacker-controlled. Record its fingerprint only.
                "iss_sha256": iss.map(|s| hex::encode(Sha256::digest(s.as_bytes()))),
                "replaced": replaced,
            }),
        );
        self.notify_oauth(format!("{by} connected {name}."));
        Ok(app.name.clone())
    }

    /// Forgets the stored refresh token and any minted access token.
    pub async fn disconnect_oauth(&self, name: &str, by: &str) -> Result<(), OpError> {
        // Incident response is allowed even while admission is closed. Only
        // removal and the configured revocation endpoint get this exception.
        let turn = self.app_turn(name).map_err(OpError::invalid)?;
        let _turn = turn.lock().await;
        let config = self.config();
        let app = config
            .oauth_app(name)
            .ok_or_else(|| OpError::invalid("Unknown OAuth app."))?;
        let token = {
            let _reload = self.bound_turn(name, &turn).map_err(OpError::failed)?;
            let mut grants = lock(&self.oauth.grants);
            let token = grants.refresh_token(app);
            grants
                .remove(name, false, self)
                .map_err(|_| OpError::failed("The refresh token could not be removed."))?;
            lock(&self.oauth.consents).retain(|_, consent| consent.app != name);
            self.oauth.forget(name);
            lock(&self.oauth.cache).lost.remove(name);
            token
        };
        self.audit(
            "oauth_disconnect",
            json!({"app": name, "by": by, "reason": "the approver disconnected it", "had_token": token.is_some()}),
        );
        if let Some(token) = token {
            self.notify_oauth(format!("{by} disconnected {name}."));
            if let Some(url) = &app.revocation_url {
                let outcome = if self.revoke(app, url, &token, &turn).await.is_ok() {
                    "ok"
                } else {
                    "failed"
                };
                self.audit(
                    "oauth_revoke",
                    json!({"app": name, "by": by, "outcome": outcome}),
                );
            }
        }
        Ok(())
    }

    /// RFC 7009: never follow a redirect, and ignore the response body.
    async fn revoke(
        &self,
        app: &OAuthApp,
        url: &str,
        token: &str,
        turn: &Arc<tokio::sync::Mutex<()>>,
    ) -> Result<(), ()> {
        drop(self.bound_turn(&app.name, turn).map_err(|_| ())?);
        let secret = self.client_secret(app).await.map_err(|_| ())?;
        let mut form = Zeroizing::new(String::new());
        form_pair(&mut form, "token_type_hint", "refresh_token");
        form_pair(&mut form, "token", token);
        let request =
            client_post(self.http(), url, app, secret.as_deref(), form).map_err(|_| ())?;
        #[cfg(test)]
        self.before_dispatch().await;
        drop(self.bound_turn(&app.name, turn).map_err(|_| ())?);
        let response = request.send().await.map_err(|_| ())?;
        (response.status() == reqwest::StatusCode::OK)
            .then_some(())
            .ok_or(())
    }

    /// Retry locally, even on a cache hit. A storage outage must not trigger
    /// another token exchange, a push storm or an outage for allowed calls.
    pub(super) fn retry_oauth_save(&self) {
        let mut grants = lock(&self.oauth.grants);
        if !grants.unsaved.is_empty() {
            let _ = grants.save(self);
        }
    }

    /// An access token for one forward: the one in memory while it has more
    /// than a minute left, otherwise a new one from the refresh token. The
    /// error never includes a token or the client secret.
    pub(crate) async fn oauth_access(
        &self,
        name: &str,
        session: &str,
    ) -> Result<Arc<Zeroizing<String>>, String> {
        let turn = self.oauth_turn(name)?;
        let _turn = turn.lock().await;
        if lock(&self.inner)
            .sessions
            .get(session)
            .is_none_or(|s| !s.is_open(unix_now()))
        {
            return Err("session ended".into());
        }
        let config = self.config();
        let app = config
            .oauth_app(name)
            .ok_or_else(|| "no such OAuth app".to_string())?;
        self.retry_oauth_save();
        let refresh_token = {
            let _reload = self.current_turn(name, &turn)?;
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
            drop(cache);
            lock(&self.oauth.grants).refresh_token(app).ok_or_else(|| {
                "the OAuth app is not connected; give consent on the admin page".to_string()
            })?
        };
        let secret = match self.client_secret(app).await {
            Ok(secret) => secret,
            Err(_) => {
                let _reload = self.current_turn(name, &turn)?;
                lock(&self.oauth.cache)
                    .failed
                    .insert(name.to_string(), Instant::now());
                self.audit(
                    "oauth_refresh",
                    json!({
                        "app": name,
                        "session": session,
                        "outcome": "failed",
                        "error": "client_secret_unavailable",
                    }),
                );
                return Err("client secret unavailable".into());
            }
        };
        #[cfg(test)]
        self.before_dispatch().await;
        let permit = self.exchange_permit(name, &turn, Some(session))?;
        let grant = TokenGrant::Refresh(&refresh_token);
        let result = token_request(self.http(), app, secret.as_deref(), grant, permit).await;
        let _reload = self.current_turn(name, &turn).inspect_err(|_| {
            self.audit(
                "oauth_refresh",
                json!({
                    "app": name,
                    "session": session,
                    "outcome": "failed",
                    "error": "app_changed",
                }),
            );
        })?;
        match result {
            Ok(tokens) => {
                let rotated = tokens.refresh_token.is_some();
                let scopes = tokens
                    .scope
                    .as_deref()
                    .map(|s| GrantedScopes::new(app, Some(s)));
                let extra = scopes.as_ref().map(|s| s.extra);
                let saved = lock(&self.oauth.grants).refreshed(
                    name,
                    tokens.refresh_token.as_ref().map(|token| token.as_str()),
                    scopes,
                    self,
                );
                if let Err(err) = &saved {
                    eprintln!("boopie oauth: {name}: {err}");
                }
                self.oauth.remember(name, &tokens);
                self.audit(
                    "oauth_refresh",
                    json!({
                        "app": name,
                        "session": session,
                        "extra_scopes": extra,
                        "outcome": "ok",
                        "rotated": rotated,
                        "expires_in": tokens.lifetime,
                        "saved": saved.is_ok(),
                    }),
                );
                Ok(tokens.access_token.clone())
            }
            Err(TokenError::Refused(code)) if code == "invalid_grant" => {
                let removed = lock(&self.oauth.grants).remove(name, true, self);
                if let Err(err) = &removed {
                    eprintln!("boopie oauth: {name}: {err}");
                }
                self.oauth.forget(name);
                lock(&self.oauth.cache)
                    .lost
                    .insert(name.to_string(), unix_now());
                self.audit(
                    "oauth_refresh",
                    json!({"app": name, "session": session, "outcome": "refused", "error": code}),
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
                    json!({"app": name, "session": session, "outcome": "failed", "error": err.code()}),
                );
                Err(format!(
                    "the token endpoint did not issue a token ({})",
                    err.code()
                ))
            }
        }
    }

    /// A late 401 must not evict a newer mint, even if the provider reused
    /// the same token text. Never replay the failed upstream request.
    pub(crate) fn reject_oauth_access(&self, name: &str, used: &Arc<Zeroizing<String>>) {
        let mut cache = lock(&self.oauth.cache);
        if cache
            .minted
            .get(name)
            .is_some_and(|mint| Arc::ptr_eq(&mint.token, used))
        {
            cache.minted.remove(name);
        }
    }

    /// Drops the minted access token, so the next forward refreshes.
    #[cfg(test)]
    pub(crate) fn expire_oauth_access(&self, name: &str) {
        lock(&self.oauth.cache).minted.remove(name);
    }

    fn oauth_turn(&self, name: &str) -> Result<Arc<tokio::sync::Mutex<()>>, String> {
        let turn = self.app_turn(name)?;
        self.require_running(&lock(&self.inner))
            .map_err(|_| "releases paused")?;
        Ok(turn)
    }

    fn app_turn(&self, name: &str) -> Result<Arc<tokio::sync::Mutex<()>>, String> {
        let _reload = lock(&self.reload_lock);
        if self.config().oauth_app(name).is_none() {
            return Err("no such OAuth app".to_string());
        }
        Ok(Arc::clone(
            lock(&self.oauth.turns).entry(name.to_string()).or_default(),
        ))
    }

    /// Check and publish under the same lock as config swap and reconciliation.
    /// Never hold this guard while awaiting the provider or the app's turn.
    fn current_turn(
        &self,
        name: &str,
        turn: &Arc<tokio::sync::Mutex<()>>,
    ) -> Result<MutexGuard<'_, ()>, String> {
        let guard = self.bound_turn(name, turn)?;
        self.require_running(&lock(&self.inner))
            .map_err(|_| "releases paused")?;
        Ok(guard)
    }

    fn exchange_permit(
        &self,
        name: &str,
        turn: &Arc<tokio::sync::Mutex<()>>,
        session: Option<&str>,
    ) -> Result<super::DispatchGuard, String> {
        let _reload = self.bound_turn(name, turn)?;
        let inner = lock(&self.inner);
        self.require_running(&inner)
            .map_err(|_| "releases paused")?;
        let session = session
            .map(|id| {
                inner
                    .sessions
                    .get(id)
                    .filter(|s| s.is_open(unix_now()))
                    .ok_or("session ended")
            })
            .transpose()?;
        inner
            .dispatch_guard(session)
            .ok_or_else(|| "session ended".into())
    }

    fn bound_turn(
        &self,
        name: &str,
        turn: &Arc<tokio::sync::Mutex<()>>,
    ) -> Result<MutexGuard<'_, ()>, String> {
        let guard = lock(&self.reload_lock);
        if lock(&self.oauth.turns)
            .get(name)
            .is_some_and(|active| Arc::ptr_eq(active, turn))
        {
            Ok(guard)
        } else {
            Err("the OAuth app changed during the request".into())
        }
    }

    /// After a reload: forget the refresh tokens of apps that left the
    /// config or whose issuer, token URL or client id changed, the way
    /// startup does. The token leaves memory even if the file write fails;
    /// the next start drops it from the file for the same reason.
    pub(crate) fn reconcile_oauth(&self, previous: &TrustConfig, config: &TrustConfig) {
        // Pending and in-flight first consents have no stored grant yet.
        for app in &previous.oauth_apps {
            if config.oauth_app(&app.name).is_none_or(|new| {
                binding(new) != binding(app) || new.revocation_url != app.revocation_url
            }) {
                lock(&self.oauth.turns).remove(&app.name);
                lock(&self.oauth.consents).retain(|_, consent| consent.app != app.name);
                self.oauth.forget(&app.name);
                lock(&self.oauth.cache).lost.remove(&app.name);
            }
        }
        let dropped = {
            let mut grants = lock(&self.oauth.grants);
            let dropped = drop_stale(&mut grants.list, config);
            if !dropped.is_empty() {
                for gone in &dropped {
                    grants.unsaved.remove(&gone.app);
                }
                if grants.save(self).is_err() {
                    eprintln!("boopie: the OAuth store could not be saved after a reload");
                }
            }
            dropped
        };
        for gone in dropped {
            self.audit(
                "oauth_disconnect",
                json!({"app": gone.app, "by": "reload", "reason": gone.reason, "had_token": true}),
            );
            self.notify_oauth(format!(
                "Dropped {} (connected by {}): {}.",
                gone.app, gone.by, gone.reason
            ));
        }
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
            Some(Source::OAuth(_) | Source::Mint(_)) => {
                Err("a client secret cannot come from a token issuer".into())
            }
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
    access_token: Arc<Zeroizing<String>>,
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
    permit: super::DispatchGuard,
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
    let request = client_post(http, &app.token_url, app, secret, form)?;
    if permit.revoked() {
        return Err(TokenError::Failed("session_ended"));
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| TokenError::Failed("no_answer"))?;
    drop(permit);
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE as u64)
    {
        return Err(TokenError::Failed("too_large"));
    }
    let status = response.status();
    // Never reallocate and leave an unwiped buffer behind.
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| TokenError::Failed("no_answer"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE {
            return Err(TokenError::Failed("too_large"));
        }
        body.extend_from_slice(&chunk);
    }
    parse_token_response(status.as_u16(), &body)
}

fn client_post(
    http: &reqwest::Client,
    url: &str,
    app: &OAuthApp,
    secret: Option<&String>,
    mut form: Zeroizing<String>,
) -> Result<reqwest::RequestBuilder, TokenError> {
    let mut builder = http
        .post(url)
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
    Ok(builder.body(form.as_bytes().to_vec()))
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
    // The body is bounded and GrantedScopes only retains configured names.
    let scope = parsed.scope.take();
    Ok(Tokens {
        access_token: Arc::new(access_token),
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

fn valid_state(state: &str) -> bool {
    state.len() == 64
        && state
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_code(code: &str) -> bool {
    !code.is_empty() && code.len() <= 2048 && code.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Never echo arbitrary provider text, even if it looks like an error code.
fn clean_code(code: &str) -> String {
    match code {
        "invalid_request"
        | "invalid_client"
        | "invalid_grant"
        | "unauthorized_client"
        | "unsupported_grant_type"
        | "invalid_scope"
        | "access_denied"
        | "unsupported_response_type"
        | "server_error"
        | "temporarily_unavailable"
        | "bad_verification_code" => code.into(),
        _ => "unknown".into(),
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
