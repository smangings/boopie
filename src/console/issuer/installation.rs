//! Repository-scoped app installation token. The assertion goes only to
//! the configured API origin, never on the agent's request.
use std::collections::{BTreeMap, BTreeSet};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use serde_json::json;

use super::*;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub(super) key: Key,
    app_id: u64,
    installation_id: u64,
    repository_ids: Vec<u64>,
    permissions: BTreeMap<String, String>,
    ttl_secs: u64,
}

#[derive(Deserialize)]
struct Grant {
    token: Secret,
    expires_at: String,
    repository_selection: String,
    repositories: Vec<Repository>,
    permissions: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Repository {
    id: u64,
}

fn sign(encoded: &str, message: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let der = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| ())?);
    // ring rounds its minimum modulus length up to a whole byte. Check
    // the exact bit count on the borrowed PKCS#1 integer first.
    let parsed = pkcs1::RsaPrivateKey::try_from(der.as_slice()).map_err(|_| ())?;
    let n = parsed.modulus.as_bytes();
    let bits = n.len() * 8 - n.first().ok_or(())?.leading_zeros() as usize;
    if !(2048..=4096).contains(&bits) {
        return Err(());
    }
    let key = RsaKeyPair::from_der(&der).map_err(|_| ())?;
    let mut signature = Zeroizing::new(vec![0; key.public().modulus_len()]);
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        message,
        &mut signature,
    )
    .map_err(|_| ())?;
    Ok(signature)
}

pub(super) fn valid_key(encoded: &str) -> bool {
    // Some CRT consistency checks happen only during signing. Exercise
    // those at file validation time too, without producing a usable JWT.
    sign(encoded, b"key consistency check").is_ok()
}

#[cfg(test)]
#[test]
fn rejects_malformed_and_weak_private_keys() {
    use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey};

    let weak = RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).expect("weak fixture");
    let der = weak.to_pkcs1_der().expect("DER");
    assert!(!valid_key(&STANDARD.encode(der.as_bytes())));
    assert!(!valid_key(&STANDARD.encode(b"not a private key")));
    assert!(!valid_key("!"));
}

impl Installation {
    pub(super) fn valid(&self) -> bool {
        self.ttl_secs == 3600
            && self.app_id > 0
            && self.installation_id > 0
            && (1..=20).contains(&self.repository_ids.len())
            && !self.repository_ids.contains(&0)
            && self.repository_ids.iter().collect::<BTreeSet<_>>().len()
                == self.repository_ids.len()
            && !self.permissions.is_empty()
            && self.permissions.iter().all(|(name, level)| {
                matches!(
                    name.as_str(),
                    "contents" | "issues" | "pull_requests" | "checks" | "statuses" | "actions"
                ) && matches!(level.as_str(), "read" | "write")
            })
    }

    fn assertion(&self, key: &str) -> Result<Secret> {
        let now = unix_now();
        let claims = json!({"iat": now.saturating_sub(60), "exp": now + 300, "iss": self.app_id});
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let mut jwt = Zeroizing::new(format!("{header}.{payload}"));
        let signature = sign(key, jwt.as_bytes())?;
        jwt.push('.');
        URL_SAFE_NO_PAD.encode_string(&signature, &mut jwt);
        Ok(jwt)
    }

    fn check(&self, grant: &Grant) -> Result<u64> {
        let ids: BTreeSet<_> = grant.repositories.iter().map(|r| r.id).collect();
        if grant.repository_selection != "selected"
            || ids.len() != grant.repositories.len()
            || ids != self.repository_ids.iter().copied().collect()
            || !token(&grant.token)
            || !grant
                .token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
            || !self
                .permissions
                .iter()
                .all(|(name, level)| grant.permissions.get(name) == Some(level))
            || grant.permissions.iter().any(|(name, level)| {
                // Read-only metadata is mandatory for every installation.
                !(name == "metadata" && level == "read")
                    && self.permissions.get(name) != Some(level)
            })
        {
            return Err(());
        }
        expires(&grant.expires_at, self.ttl_secs, unix_now())
    }

    pub(super) async fn issue(
        &self,
        http: &Client,
        request: &mut Request,
        key: &str,
        patterns: bool,
    ) -> Result<Issued> {
        let origin = request.url().origin().ascii_serialization();
        let url = format!(
            "{origin}/app/installations/{}/access_tokens",
            self.installation_id
        );
        let jwt = self.assertion(key)?;
        let body = json!({"repository_ids": self.repository_ids, "permissions": self.permissions});
        let reply = http
            .post(url)
            .bearer_auth(jwt.as_str())
            .header("user-agent", "boopie")
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|_| ())?;
        let grant: Grant = serde_json::from_slice(&response(reply, 201).await?).map_err(|_| ())?;
        let expires = self.check(&grant)?;
        if grant.token == jwt || grant.token.as_str() == key {
            return Err(());
        }
        let bearer = Zeroizing::new(format!("Bearer {}", grant.token.as_str()));
        request.headers_mut().insert(
            "authorization",
            placement::sensitive(&bearer).map_err(|_| ())?,
        );
        let mut scrubber = Scrubber::issued(patterns);
        scrubber.add(&grant.token);
        scrubber.add(&jwt);
        Ok(Issued::Forward {
            scrubber,
            expires,
            revoke: None,
        })
    }
}
