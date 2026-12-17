//! The body of a secret request carried inside an Agent Access credential query.
//!
//! The Noise channel is only transport. This payload carries the identity
//! token's secret half (64 hex characters), the secret names, the command
//! digest, and a nonce. The broker hashes that secret and compares the hash.
//! Callers must not log the encoded query: it contains the secret.

use std::ffi::OsStr;

use ap_client::{CredentialData, CredentialQuery};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bws::acceptable;
use crate::identities::valid_env_name;

pub const PREFIX: &str = "boopie-secret:v1:";
pub const MAX_NAMES: usize = 16;
/// Shown on the approval page. The digest still binds the real command.
pub const MAX_COMMAND_LINE: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretQuery {
    pub names: Vec<String>,
    pub cmd: String,
    pub nonce: String,
    /// 64 lowercase hex characters. The secret half of the identity token.
    pub token: String,
    /// Length-capped command line for the approver. Not a substitute for `cmd`.
    pub line: String,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    v: u32,
    names: Vec<String>,
    cmd: String,
    nonce: String,
    token: String,
    #[serde(default)]
    line: String,
}

/// SHA-256 of the command line: the arguments joined by a NUL byte.
pub fn command_digest(args: &[impl AsRef<OsStr>]) -> Result<String, &'static str> {
    if args.is_empty() || args.len() > 64 {
        return Err("command");
    }
    let mut hasher = Sha256::new();
    for (i, arg) in args.iter().enumerate() {
        let bytes = arg.as_ref().as_encoded_bytes();
        if bytes.is_empty() || bytes.len() > 1024 || bytes.contains(&0) {
            return Err("command");
        }
        if i > 0 {
            hasher.update([0u8]);
        }
        hasher.update(bytes);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// A display form of `args`, capped at [`MAX_COMMAND_LINE`] characters.
/// Control characters are dropped. The digest is what the grant binds.
pub fn command_line(args: &[impl AsRef<OsStr>]) -> String {
    let mut out = String::new();
    for arg in args {
        let piece: String = arg
            .as_ref()
            .to_string_lossy()
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        if piece.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        for ch in piece.chars() {
            if out.chars().count() >= MAX_COMMAND_LINE {
                return out;
            }
            out.push(ch);
        }
    }
    if out.is_empty() {
        "command".into()
    } else {
        out
    }
}

pub fn is_secret_query(query: &CredentialQuery) -> bool {
    matches!(query, CredentialQuery::Id(id) if id.starts_with(PREFIX))
}

/// Correlation key for a secret query. The raw query holds the token, so the
/// broker keeps this hash instead of the query text.
pub fn correlation_key(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

pub fn encode(query: &SecretQuery) -> Result<String, &'static str> {
    validate(query)?;
    let wire = Wire {
        v: 2,
        names: query.names.clone(),
        cmd: query.cmd.clone(),
        nonce: query.nonce.clone(),
        token: query.token.clone(),
        line: query.line.clone(),
    };
    let bytes = serde_json::to_vec(&wire).map_err(|_| "encode")?;
    if bytes.len() > 2048 {
        return Err("encode");
    }
    Ok(format!("{PREFIX}{}", hex::encode(bytes)))
}

pub fn decode(raw: &str) -> Result<SecretQuery, &'static str> {
    let Some(hex_body) = raw.strip_prefix(PREFIX) else {
        return Err("not a secret request");
    };
    if hex_body.len() > 4096 || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("malformed secret request");
    }
    let bytes = hex::decode(hex_body).map_err(|_| "malformed secret request")?;
    let wire: Wire = serde_json::from_slice(&bytes).map_err(|_| "malformed secret request")?;
    if wire.v != 2 {
        return Err("malformed secret request");
    }
    let query = SecretQuery {
        names: wire.names,
        cmd: wire.cmd,
        nonce: wire.nonce,
        token: wire.token,
        line: wire.line,
    };
    validate(&query)?;
    Ok(query)
}

pub fn decode_query(query: &CredentialQuery) -> Result<SecretQuery, &'static str> {
    match query {
        CredentialQuery::Id(id) => decode(id),
        _ => Err("not a secret request"),
    }
}

fn validate(query: &SecretQuery) -> Result<(), &'static str> {
    if query.names.is_empty() || query.names.len() > MAX_NAMES {
        return Err("malformed secret request");
    }
    let mut seen = Vec::new();
    for name in &query.names {
        if !valid_env_name(name) || seen.iter().any(|s: &String| s == name) {
            return Err("malformed secret request");
        }
        seen.push(name.clone());
    }
    if !is_hex(&query.cmd, 64) || !is_hex(&query.nonce, 32) || !is_hex(&query.token, 64) {
        return Err("malformed secret request");
    }
    let line_len = query.line.chars().count();
    if line_len == 0 || line_len > MAX_COMMAND_LINE || query.line.chars().any(|c| c.is_control()) {
        return Err("malformed secret request");
    }
    Ok(())
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The only bytes sent back are the requested values, as a JSON object in
/// `password`. Every other field stays empty so the secret-store token has
/// nowhere to ride.
pub fn credential_from_values(
    values: &[(String, Zeroizing<String>)],
) -> Result<CredentialData, &'static str> {
    let mut map = serde_json::Map::new();
    for (name, value) in values {
        if !valid_env_name(name) || !acceptable(value) {
            return Err("bad secret value");
        }
        map.insert(
            name.clone(),
            serde_json::Value::String(value.as_str().to_owned()),
        );
    }
    let json = serde_json::to_string(&map).map_err(|_| "bad secret value")?;
    Ok(CredentialData {
        username: None,
        password: Some(Zeroizing::new(json)),
        totp: None,
        uri: None,
        notes: None,
        credential_id: Some("boopie-secret".into()),
        domain: None,
    })
}

/// Accept a reply only when it is exactly the requested names and nothing else.
pub fn values_from_credential(
    data: &CredentialData,
    names: &[String],
) -> Result<Vec<(String, Zeroizing<String>)>, &'static str> {
    if data.username.is_some()
        || data.totp.is_some()
        || data.uri.is_some()
        || data.notes.is_some()
        || data.domain.is_some()
        || data.credential_id.as_deref() != Some("boopie-secret")
    {
        return Err("unexpected credential fields");
    }
    let Some(password) = data.password.as_ref() else {
        return Err("missing secret values");
    };
    let parsed: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(password).map_err(|_| "bad secret values")?;
    if parsed.len() != names.len() {
        return Err("secret names do not match");
    }
    if parsed
        .keys()
        .any(|key| !names.iter().any(|name| name == key))
    {
        return Err("secret names do not match");
    }
    let mut out = Vec::new();
    for name in names {
        match parsed.get(name) {
            Some(serde_json::Value::String(value)) if acceptable(value) => {
                out.push((name.clone(), Zeroizing::new(value.clone())));
            }
            _ => return Err("secret names do not match"),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bad_payload_is_refused_and_extra_fields_cannot_carry_a_token() {
        assert!(decode("boopie-secret:v1:zzzz").is_err());
        assert!(decode("boopie-secret:v1:").is_err());
        assert!(!is_secret_query(&CredentialQuery::Id("other".into())));
        let query = SecretQuery {
            names: vec!["FOO".into()],
            cmd: "ab".repeat(32),
            nonce: "cd".repeat(16),
            token: "ef".repeat(32),
            line: "tool --once".into(),
        };
        let encoded = encode(&query).expect("encode");
        assert!(is_secret_query(&CredentialQuery::Id(encoded.clone())));
        assert_eq!(decode(&encoded).expect("decode"), query);

        let mut data = credential_from_values(&[("FOO".into(), Zeroizing::new("s3cret".into()))])
            .expect("credential");
        assert!(values_from_credential(&data, &["FOO".into()]).is_ok());
        data.notes = Some("canary-token".into());
        assert!(values_from_credential(&data, &["FOO".into()]).is_err());
        let text = data.password.expect("password");
        assert!(!text.contains("canary-token"));
    }

    #[test]
    fn command_digest_changes_with_the_argument() {
        let a = command_digest(&["tool", "one"]).expect("a");
        let b = command_digest(&["tool", "two"]).expect("b");
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        let line = command_line(&["tool", "one"]);
        assert_eq!(line, "tool one");
        assert!(
            command_line(&["x".repeat(MAX_COMMAND_LINE + 40)])
                .chars()
                .count()
                <= MAX_COMMAND_LINE
        );
    }
}
