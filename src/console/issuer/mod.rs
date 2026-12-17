//! Request-local credential issuers. Only the binding is part of config;
//! neither bootstrap material nor results enter the OAuth cache or session.
mod certificate;
mod cloud;
mod installation;
mod lease;

use std::path::Path;
use std::time::Duration;

use reqwest::{Client, Request, Response};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use super::config::Source;
use super::scrub::Scrubber;
use super::{Console, ForwardNow, placement, read_credential, unix_now};

static SLOTS: Semaphore = Semaphore::const_new(8);
const MAX_RESPONSE: usize = 128 * 1024;
const FAILED: &str = "credential issuance failed";
type Secret = Zeroizing<String>;
// Discard provider, codec, key and HTTP errors at their origin. The console
// records credential errors verbatim in the audit log.
type Result<T> = std::result::Result<T, ()>;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CredentialIssuer {
    Installation(installation::Installation),
    Cloud(cloud::Cloud),
    Database(lease::Database),
    Certificate(certificate::Certificate),
}

impl std::fmt::Debug for CredentialIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind())
    }
}

/// An externally tagged enum admits exactly one reference, never another issuer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Key {
    ValueFile(String),
    Secret(String),
}

impl Key {
    pub(super) fn source(&self) -> Source {
        match self {
            Self::ValueFile(name) => Source::File(name.clone()),
            Self::Secret(name) => Source::SecretStore(name.clone()),
        }
    }

    async fn read(&self, console: &Console) -> Result<Secret> {
        match self {
            Self::ValueFile(name) => read_credential(&console.creds, name).map_err(|_| ()),
            Self::Secret(name) => {
                let store = console.secret_store.as_ref().ok_or(())?;
                placement::check_value(store.fetch(name).await.map_err(|_| ())?).map_err(|_| ())
            }
        }
    }
}

pub(super) enum Issued {
    // The request has already been authenticated in place.
    Forward {
        scrubber: Scrubber,
        expires: u64,
        revoke: Option<lease::Revoke>,
    },
    Certificate {
        public: String,
        expires: u64,
    },
}

impl CredentialIssuer {
    pub(super) fn kind(&self) -> &'static str {
        match self {
            Self::Installation(_) => "installation",
            Self::Cloud(_) => "cloud",
            Self::Database(_) => "database",
            Self::Certificate(_) => "certificate",
        }
    }

    pub(super) fn key(&self) -> &Key {
        match self {
            Self::Installation(i) => &i.key,
            Self::Cloud(i) => &i.key,
            Self::Database(i) => &i.key,
            Self::Certificate(i) => &i.key,
        }
    }

    pub(super) fn validate(
        &self,
        scheme: &str,
        host: &str,
    ) -> std::result::Result<(), &'static str> {
        if scheme != "https" && !test_origin(scheme, host) {
            return Err("requires an HTTPS service");
        }
        match self.key() {
            Key::ValueFile(name)
                if crate::sealed::check_name(name).is_ok()
                    && !matches!(
                        name.as_str(),
                        "metrics_token"
                            | "bws_token"
                            | "audit_otlp_headers"
                            | crate::secrets::NTFY_TOKEN_FILE
                            | crate::secrets::SLACK_WEBHOOK_FILE
                            | crate::secrets::IDENTITY_FILE
                            | crate::secrets::PSKS_FILE
                            | crate::secrets::ITEMS_FILE
                    ) => {}
            Key::Secret(name) if crate::identities::valid_env_name(name) => {}
            _ => return Err("invalid bootstrap reference"),
        }
        let valid = match self {
            Self::Installation(i) => i.valid(),
            Self::Cloud(i) => i.valid(),
            Self::Database(i) => i.valid(),
            Self::Certificate(i) => i.valid(),
        };
        if !valid {
            return Err("invalid issuer, scope, key or lifetime");
        }
        Ok(())
    }

    pub(super) fn check_key(&self, dir: &Path, has_store: bool) -> std::result::Result<(), String> {
        match self.key() {
            Key::Secret(_) if !has_store => Err("credential issuer requires a secret store".into()),
            Key::Secret(_) => Ok(()),
            Key::ValueFile(name) => {
                let key = read_credential(dir, name)?;
                let ok = match self {
                    Self::Installation(_) => installation::private_key(&key).is_ok(),
                    Self::Certificate(i) => i.private_key(&key).is_ok(),
                    Self::Database(_) => token(&key),
                    Self::Cloud(_) => cloud::bootstrap(&key).is_ok(),
                };
                if ok {
                    Ok(())
                } else {
                    Err("invalid credential issuer key".into())
                }
            }
        }
    }

    pub(super) fn allows(&self, method: &str, path: &str) -> bool {
        !matches!(self, Self::Certificate(_)) || (method == "POST" && path == "/certificate")
    }

    pub(super) async fn issue(
        &self,
        console: &Console,
        permit: &ForwardNow,
        request: &mut Request,
    ) -> std::result::Result<Issued, String> {
        let _timer = console.metrics.mint.timer();
        let _slot = SLOTS.try_acquire().map_err(|_| FAILED.to_owned())?;
        let work = async {
            let url = request.url();
            let method = request.method().as_str();
            if !self.allows(method, url.path())
                || (matches!(self, Self::Certificate(_))
                    && (url.query().is_some() || request.body().is_some()))
                || (matches!(self, Self::Cloud(_)) && !cloud::unsigned(request))
                || !console.fence(permit, method, url.path())
            {
                return Err(());
            }
            let key = self.key().read(console).await?;
            // Store I/O can outlive a grant, session, or trust binding.
            if !console.fence(permit, method, url.path()) {
                return Err(());
            }
            let patterns = permit.injection.scrub_patterns;
            let http = console.http();
            match self {
                Self::Certificate(i) => i.issue(&key),
                Self::Installation(i) => i.issue(http, request, &key, patterns).await,
                Self::Cloud(i) => i.issue(http, request, &key, patterns).await,
                Self::Database(i) => i.issue(http, request, key, patterns).await,
            }
        };
        tokio::time::timeout(Duration::from_secs(10), work)
            .await
            .ok()
            .and_then(|r| r.ok())
            .ok_or_else(|| FAILED.to_owned())
    }
}

// Production never allows cleartext, not even on loopback.
fn test_origin(scheme: &str, host: &str) -> bool {
    cfg!(test) && scheme == "http" && host.starts_with("127.0.0.1:")
}

/// Only a canonical origin. Paths, user info, query and redirects cannot
/// change the endpoint. The provider implementation supplies the path.
fn origin(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    url.origin().ascii_serialization() == raw
        && (url.scheme() == "https"
            || test_origin(
                url.scheme(),
                raw.strip_prefix("http://").unwrap_or_default(),
            ))
}

fn token(s: &str) -> bool {
    (super::scrub::MIN_VALUE_LEN..=4096).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_graphic())
}

fn expires(text: &str, ttl: u64) -> Result<u64> {
    let date = OffsetDateTime::parse(text, &Rfc3339).map_err(|_| ())?;
    let end = u64::try_from(date.unix_timestamp()).map_err(|_| ())?;
    let now = unix_now();
    if end <= now || end > now + ttl {
        return Err(());
    }
    Ok(end)
}

async fn response(mut response: Response, expected: u16) -> Result<Zeroizing<Vec<u8>>> {
    if response.status() != expected
        || response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE as u64)
    {
        return Err(());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if bytes.len() + chunk.len() > MAX_RESPONSE {
            return Err(());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
