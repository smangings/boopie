//! A registration is only a candidate. Only the operator's private trust file
//! can authorize a credential. Approval challenges live on the actual waiter,
//! not in a cookie, an approval URL or an account-wide unlocked session.

use crate::gate::{Approver, esc, page, voter_key};
use crate::safe_file::{self, ReadFile};
use crate::util::{ct_eq, random_hex};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use webauthn_rs::prelude::*;

#[cfg(test)]
pub(crate) mod tests;

const TTL: Duration = Duration::from_secs(90);
const MAX_FILE: u64 = 256 * 1024;
pub(super) const SCRIPT: &str = include_str!("passkey.js");
pub(super) const UNAVAILABLE: &str =
    "<p>Passkey verification required. Reload or contact the operator.</p>";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    owner: String,
    origin: String,
    handle: Uuid,
    key: Passkey,
}

pub(crate) struct Passkeys {
    dir: OwnedFd,
    origin: String,
    rp: Webauthn,
    trusted: Vec<Record>,
    revision: [u8; 32],
    registrations: Mutex<Challenges<(Uuid, PasskeyRegistration)>>,
}

struct Challenge<T> {
    csrf: String,
    owner: String,
    expires: Instant,
    state: T,
}

struct Challenges<T>(VecDeque<Challenge<T>>);

impl<T> Default for Challenges<T> {
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

impl<T> Challenges<T> {
    fn issue(&mut self, csrf: &str, owner: String, lifetime: Duration, state: T) {
        if self.0.len() >= 16 {
            self.0.pop_front();
        }
        self.0.push_back(Challenge {
            csrf: csrf.into(),
            owner,
            expires: Instant::now() + lifetime.min(TTL),
            state,
        });
    }

    fn take(&mut self, csrf: &str, owner: &str) -> Option<Challenge<T>> {
        let at = self
            .0
            .iter()
            .position(|entry| ct_eq(entry.csrf.as_bytes(), csrf.as_bytes()))?;
        let entry = self.0.remove(at)?;
        (entry.owner == owner && entry.expires > Instant::now()).then_some(entry)
    }
}

#[derive(Default)]
pub(crate) struct StepUp {
    challenges: Challenges<PasskeyAuthentication>,
}

pub(crate) struct Answer<'a> {
    pub csrf: &'a str,
    pub assertion: &'a str,
}

impl StepUp {
    pub fn form(
        &mut self,
        keys: Option<&Passkeys>,
        by: &str,
        csrf: &str,
        action: &str,
        lifetime: Duration,
    ) -> Option<String> {
        let keys = keys?;
        let owner = voter_key(by)?;
        let key = &keys.trusted.iter().find(|r| r.owner == owner)?.key;
        let (options, state) = private(|| {
            keys.rp
                .start_passkey_authentication(std::slice::from_ref(key))
        })
        .ok()?;
        self.challenges.issue(csrf, owner, lifetime, state);
        form(action, csrf, &options, "Verify and approve once")
    }

    /// Called only from the locked, approve-once decision. Consume even a bad
    /// answer. The ordinary gate's single-use CSRF check is independent.
    pub fn verify(
        &mut self,
        keys: Option<&Passkeys>,
        by: &str,
        answer: Option<Answer<'_>>,
    ) -> Option<()> {
        let keys = keys?;
        let owner = voter_key(by)?;
        let answer = answer?;
        let challenge = self.challenges.take(answer.csrf, &owner)?;
        let record = keys.trusted.iter().find(|r| r.owner == owner)?;
        let assertion: PublicKeyCredential = serde_json::from_str(answer.assertion).ok()?;
        if assertion.type_ != "public-key"
            || assertion.id != URL_SAFE_NO_PAD.encode(&assertion.raw_id)
            || assertion
                .get_user_unique_id()
                .is_some_and(|id| id != record.handle.as_bytes())
            || !keys.same_origin(&assertion.response.client_data_json)
        {
            return None;
        }
        let result = private(|| {
            keys.rp
                .finish_passkey_authentication(&assertion, &challenge.state)
        })
        .ok()?;
        if !result.user_verified() || result.cred_id() != record.key.cred_id() || !keys.unchanged()
        {
            return None;
        }
        keys.check_counter(&assertion.raw_id, result.counter())?;
        (challenge.expires > Instant::now()).then_some(())
    }
}

impl Passkeys {
    pub fn open(state: &Path, origin: &str) -> Result<Option<Self>, String> {
        let path = state.join("passkeys");
        if !path
            .try_exists()
            .map_err(|_| "cannot check passkey directory")?
        {
            return Ok(None);
        }
        let dir = safe_file::open_dir(&path)?;
        safe_file::require_private_dir(&dir)?;
        let invalid = "invalid passkey origin or trust file";
        let url = Url::parse(origin).map_err(|_| invalid)?;
        if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
            return Err(invalid.into());
        }
        let rp = WebauthnBuilder::new(url.domain().ok_or(invalid)?, &url)
            .map_err(|_| invalid)?
            .rp_name("Boopie")
            .timeout(TTL)
            .build()
            .map_err(|_| invalid)?;
        let bytes = match safe_file::read_in_dir(&dir, "trusted.json", MAX_FILE)? {
            ReadFile::Bytes(bytes) => bytes,
            ReadFile::Missing => b"[]".to_vec(),
            ReadFile::Skip(_) => return Err(invalid.into()),
        };
        let trusted: Vec<Record> = serde_json::from_slice(&bytes).map_err(|_| invalid)?;
        for (i, record) in trusted.iter().enumerate() {
            if record.origin != origin
                || voter_key(&record.owner).as_ref() != Some(&record.owner)
                || trusted[..i].iter().any(|r| {
                    r.owner == record.owner
                        || r.handle == record.handle
                        || duplicate(&r.key, &record.key)
                })
            {
                return Err(invalid.into());
            }
        }
        Ok(Some(Self {
            dir,
            rp,
            origin: origin.into(),
            trusted,
            revision: Sha256::digest(bytes).into(),
            registrations: Mutex::default(),
        }))
    }

    // Never carry an assertion or a partial quorum across a trust change.
    // Installing a new list requires restarting, but removal fails closed now.
    fn unchanged(&self) -> bool {
        if safe_file::require_private_dir(&self.dir).is_err() {
            return false;
        }
        let Ok(ReadFile::Bytes(bytes)) =
            safe_file::read_in_dir(&self.dir, "trusted.json", MAX_FILE)
        else {
            return false;
        };
        Sha256::digest(bytes)[..] == self.revision
    }

    // The library compares against the registration counter. Compare against
    // subsequent votes too, including concurrent prompts and across restarts.
    fn check_counter(&self, id: &[u8], counter: u32) -> Option<()> {
        let name = format!("counter-{}", hex::encode(Sha256::digest(id)));
        let last = match safe_file::read_in_dir(&self.dir, &name, 4).ok()? {
            ReadFile::Missing => 0,
            ReadFile::Bytes(bytes) => u32::from_be_bytes(bytes.try_into().ok()?),
            ReadFile::Skip(_) => return None,
        };
        if counter == 0 && last == 0 {
            return Some(());
        }
        if counter <= last {
            return None;
        }
        safe_file::write_in_dir(&self.dir, &name, &counter.to_be_bytes()).ok()
    }

    fn same_origin(&self, client_data: &[u8]) -> bool {
        #[derive(Deserialize)]
        struct Client {
            origin: String,
            #[serde(default, rename = "crossOrigin")]
            cross_origin: bool,
        }
        serde_json::from_slice::<Client>(client_data)
            .is_ok_and(|c| !c.cross_origin && c.origin == self.origin)
    }

    /// GET starts a ceremony. POST may replace only the one untrusted staging
    /// slot; the operator checks a private snapshot against the phone's hash.
    pub fn enrollment(&self, user: &Approver, post: Option<&[u8]>) -> Option<String> {
        let owner = voter_key(&user.email)?;
        let mut pending = self.registrations.lock().ok()?;
        let Some(body) = post else {
            let csrf = random_hex(32);
            let handle = Uuid::from_bytes(rand::random());
            let (options, state) = private(|| {
                self.rp
                    .start_passkey_registration(handle, &owner, &owner, None)
            })
            .ok()?;
            let form = form("/passkeys", &csrf, &options, "Create passkey candidate")?;
            let html = page(
                "Passkey",
                &format!(
                    "<p>Prepare a passkey for {}. An operator must verify and install it separately.</p>{form}",
                    esc(&owner)
                ),
            );
            pending.issue(&csrf, owner, TTL, (handle, state));
            return Some(html);
        };
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Registration {
            csrf: String,
            assertion: String,
        }
        if !user.form_content_type {
            return None;
        }
        let form: Registration = serde_urlencoded::from_bytes(body).ok()?;
        let challenge = pending.take(&form.csrf, &owner)?;
        let (handle, state) = challenge.state;
        let credential: RegisterPublicKeyCredential = serde_json::from_str(&form.assertion).ok()?;
        if credential.type_ != "public-key"
            || !self.same_origin(&credential.response.client_data_json)
        {
            return None;
        }
        let key = private(|| self.rp.finish_passkey_registration(&credential, &state)).ok()?;
        if self.trusted.iter().any(|r| duplicate(&r.key, &key))
            || challenge.expires <= Instant::now()
        {
            return None;
        }
        let bytes = serde_json::to_vec(&Record {
            owner,
            handle,
            origin: self.origin.clone(),
            key,
        })
        .ok()?;
        safe_file::write_in_dir(&self.dir, "candidate.json", &bytes).ok()?;
        let hash = hex::encode(Sha256::digest(bytes));
        Some(page(
            "Passkey candidate",
            &format!(
                "<p>Not trusted yet. Show the operator this fingerprint in person or over an independent, authenticated channel:</p><code>{hash}</code>"
            ),
        ))
    }
}

// The verifier's diagnostic tracing includes raw client responses. Keep it
// disabled even if a caller installs a verbose subscriber.
fn private<T>(f: impl FnOnce() -> T) -> T {
    tracing::dispatcher::with_default(&tracing::Dispatch::none(), f)
}

fn duplicate(a: &Passkey, b: &Passkey) -> bool {
    a.cred_id() == b.cred_id() || a.get_public_key() == b.get_public_key()
}

fn form(action: &str, csrf: &str, options: &impl Serialize, label: &str) -> Option<String> {
    let options = esc(&serde_json::to_string(options).ok()?);
    Some(format!(
        r#"<form method="post" action="{}" id="passkey" data-options="{options}"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="assertion"><button type="submit" disabled>{label}</button><span role="status">Requires a passkey and JavaScript.</span></form><script>{SCRIPT}</script>"#,
        esc(action),
        esc(csrf)
    ))
}
