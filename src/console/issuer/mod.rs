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

const MAX_ISSUANCES: usize = 8;
static SLOTS: Semaphore = Semaphore::const_new(MAX_ISSUANCES);
const MAX_RESPONSE: usize = 128 * 1024;

pub(super) enum CredentialError {
    Denied,
    BadRequest(&'static str),
    Busy,
    Unavailable(String),
}

impl From<()> for CredentialError {
    fn from(_: ()) -> Self {
        Self::Unavailable("credential issuance failed".into())
    }
}

fn reserve(
    slots: &Semaphore,
) -> std::result::Result<tokio::sync::SemaphorePermit<'_>, CredentialError> {
    slots.try_acquire().map_err(|_| CredentialError::Busy)
}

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
                            | super::break_glass::SEED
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
                    Self::Installation(_) => installation::valid_key(&key),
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
    ) -> std::result::Result<Issued, CredentialError> {
        let url = request.url();
        let method = request.method().as_str();
        if !self.allows(method, url.path()) || !console.fence(permit, method, url.path()) {
            return Err(CredentialError::Denied);
        }
        if matches!(self, Self::Certificate(_))
            && (url.query().is_some() || request.body().is_some())
        {
            return Err(CredentialError::BadRequest(
                "certificate requests take no query or body",
            ));
        }
        if matches!(self, Self::Cloud(_)) && !cloud::unsigned(request) {
            return Err(CredentialError::BadRequest(
                "unsupported cloud signing inputs",
            ));
        }
        let _slot = reserve(&SLOTS)?;
        let _timer = console.metrics.mint.timer();
        let work = async {
            let key = self.key().read(console).await?;
            // Store I/O can outlive a grant, session, or trust binding.
            let _issuance = console
                .dispatch_permit(permit, request.method().as_str(), request.url().path())
                .filter(|guard| !guard.revoked())
                .ok_or(CredentialError::Denied)?;
            let patterns = permit.injection.scrub_patterns;
            let http = console.http();
            match self {
                Self::Certificate(i) => i.issue(&key),
                Self::Installation(i) => i.issue(http, request, &key, patterns).await,
                Self::Cloud(i) => i.issue(http, request, &key, patterns).await,
                Self::Database(i) => i.issue(http, request, key, patterns).await,
            }
            .map_err(CredentialError::from)
        };
        tokio::time::timeout(Duration::from_secs(10), work)
            .await
            .map_err(|_| ())?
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

// Only installation and STS return absolute timestamps. Tolerate a provider
// clock slightly ahead of ours, never extending the local dispatch deadline.
fn expires(text: &str, ttl: u64, now: u64) -> Result<u64> {
    const PROVIDER_SKEW: u64 = 5;
    let date = OffsetDateTime::parse(text, &Rfc3339).map_err(|_| ())?;
    let end = u64::try_from(date.unix_timestamp()).map_err(|_| ())?;
    let deadline = now.checked_add(ttl).ok_or(())?;
    let latest = deadline.checked_add(PROVIDER_SKEW).ok_or(())?;
    if end <= now || end > latest || (end == latest && date.nanosecond() != 0) {
        return Err(());
    }
    Ok(end.min(deadline))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::rfc3339;

    #[test]
    fn provider_skew_only_relaxes_the_upper_bound_on_the_response() {
        let now = 1_800_000_000;
        for ttl in [900, 3600] {
            let check = |end| expires(&rfc3339(end), ttl, now);
            let cap = now + ttl;
            assert_eq!(check(now), Err(()));
            assert_eq!(check(now + 1), Ok(now + 1));
            for delta in [0, 1, 5] {
                assert_eq!(check(cap + delta), Ok(cap));
            }
            assert_eq!(check(cap + 6), Err(()));
            let fractional = rfc3339(cap + 5).replace('Z', ".001Z");
            assert_eq!(expires(&fractional, ttl, now), Err(()));
        }
        assert!(expires(&rfc3339(now + 1), u64::MAX, now).is_err());
    }

    #[test]
    fn busy_does_not_queue_and_a_released_slot_is_reusable() {
        let isolated = Semaphore::new(MAX_ISSUANCES);
        let mut active: Vec<_> = (0..8)
            .map(|_| reserve(&isolated).ok().expect("free slot"))
            .collect();
        assert!(matches!(reserve(&isolated), Err(CredentialError::Busy)));
        active.pop();
        assert!(reserve(&isolated).is_ok());
    }
}
