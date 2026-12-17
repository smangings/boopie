//! Identity records for `boopie run --secret`.
//!
//! `BOOPIE_IDENTITIES_FILE` stores names, SHA-256 hashes, and grants. It does
//! not store the pairing secret. That secret lives in `identity_psks.json` in
//! the credentials directory, because the relay handshake needs it on both
//! sides, the same way `psks.json` does. A request presents the hash and the
//! broker compares it, in constant time, with every identity.

use std::ffi::OsStr;
use std::path::Path;

use ap_client::Psk;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::permission::Permission;
use crate::safe_file::{self, ReadFile};
use crate::secrets::{self, NamedPsk};
use crate::util::ct_eq;

pub const FILE_VAR: &str = "BOOPIE_IDENTITIES_FILE";
pub const PSK_FILE: &str = "identity_psks.json";

const MAX_FILE: u64 = 64 * 1024;
const MAX_IDENTITIES: usize = 200;
const MAX_GRANTS: usize = 64;
const VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityGrant {
    pub secret: String,
    pub permission: Permission,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub hash: String,
    pub grants: Vec<IdentityGrant>,
}

impl Identity {
    pub fn permission(&self, secret: &str) -> Option<Permission> {
        self.grants
            .iter()
            .find(|grant| grant.secret == secret)
            .map(|grant| grant.permission)
    }
}

pub struct Loaded {
    pub identities: Vec<Identity>,
    pub psks: Vec<NamedPsk>,
}

/// SHA-256 of the 64-character pairing secret, lowercase hex.
pub fn credential_hash(psk_hex: &str) -> String {
    hex::encode(Sha256::digest(psk_hex.as_bytes()))
}

/// `None` when `BOOPIE_IDENTITIES_FILE` is unset: secret injection stays off.
pub fn load(path: Option<&OsStr>, creds: &Path) -> Result<Option<Loaded>, String> {
    let Some(path) = path.filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    let path = Path::new(path);
    let identities = parse_identities(&read_required(path)?)?;
    let psks = match crate::sealed::read_if_sealed(creds, PSK_FILE)? {
        Some(bytes) => parse_psk_file(&bytes)?,
        None => {
            let bytes = Zeroizing::new(read_required(&creds.join(PSK_FILE))?);
            crate::sealed::refuse_sealed_text(PSK_FILE, &bytes)?;
            parse_psk_file(&bytes)?
        }
    };
    bind(identities, psks).map(Some)
}

fn read_required(path: &Path) -> Result<Vec<u8>, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    match safe_file::read_path(path, MAX_FILE)? {
        ReadFile::Bytes(bytes) => Ok(bytes),
        ReadFile::Missing => Err(format!("{name}: missing")),
        ReadFile::Skip(why) => Err(format!("{name}: refused ({why})")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    version: u32,
    identities: Vec<RawIdentity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIdentity {
    name: String,
    credential_hash: String,
    grants: Vec<RawGrant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGrant {
    secret: String,
    /// Omitted grants are `approval`, not `always`.
    #[serde(default)]
    permission: Option<Permission>,
}

fn parse_identities(bytes: &[u8]) -> Result<Vec<Identity>, String> {
    let raw: RawFile = serde_json::from_slice(bytes).map_err(|e| {
        format!(
            "{FILE_VAR}: not the expected JSON (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    if raw.version != VERSION {
        return Err(format!("{FILE_VAR}: version must be {VERSION}"));
    }
    if raw.identities.is_empty() {
        return Err(format!("{FILE_VAR}: no identities"));
    }
    if raw.identities.len() > MAX_IDENTITIES {
        return Err(format!("{FILE_VAR}: too many identities"));
    }
    let mut out = Vec::new();
    for raw in raw.identities {
        if !secrets::valid_name(&raw.name) {
            return Err(format!(
                "{FILE_VAR}: names must be 1-64 of A-Z a-z 0-9 . _ - and start with a letter or digit"
            ));
        }
        if out.iter().any(|id: &Identity| id.name == raw.name) {
            return Err(format!("{FILE_VAR}: name {:?} given twice", raw.name));
        }
        if !hex64(&raw.credential_hash) {
            return Err(format!(
                "{FILE_VAR}: credential_hash must be 64 lowercase hex characters"
            ));
        }
        if out
            .iter()
            .any(|id: &Identity| id.hash == raw.credential_hash)
        {
            return Err(format!("{FILE_VAR}: credential hash given twice"));
        }
        if raw.grants.len() > MAX_GRANTS {
            return Err(format!("{FILE_VAR}: too many grants for one identity"));
        }
        let mut grants = Vec::new();
        for grant in raw.grants {
            if !valid_env_name(&grant.secret) {
                return Err(format!(
                    "{FILE_VAR}: a secret name must be an environment variable name"
                ));
            }
            if grants
                .iter()
                .any(|g: &IdentityGrant| g.secret == grant.secret)
            {
                return Err(format!("{FILE_VAR}: secret {:?} given twice", grant.secret));
            }
            grants.push(IdentityGrant {
                secret: grant.secret,
                permission: grant.permission.unwrap_or(Permission::Approval),
            });
        }
        out.push(Identity {
            name: raw.name,
            hash: raw.credential_hash,
            grants,
        });
    }
    Ok(out)
}

fn parse_psk_file(bytes: &[u8]) -> Result<Vec<NamedPsk>, String> {
    let entries: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(bytes)
        .map_err(|e| {
            format!(
                "{PSK_FILE}: not the expected JSON (line {}, column {})",
                e.line(),
                e.column()
            )
        })?;
    if entries.is_empty() {
        return Err(format!("{PSK_FILE}: no entries"));
    }
    let mut out = Vec::new();
    for (name, value) in entries {
        if !secrets::valid_name(&name) {
            return Err(format!("{PSK_FILE}: a name is not allowed"));
        }
        let Some(text) = value.as_str() else {
            return Err(format!("{PSK_FILE}: a value is not a string"));
        };
        let text = text.trim();
        if !hex64(text) {
            return Err(format!(
                "{PSK_FILE}: a pairing secret must be 64 lowercase hex characters"
            ));
        }
        let psk = Psk::from_hex(text)
            .map_err(|_| format!("{PSK_FILE}: a pairing secret is not valid"))?;
        if out.iter().any(|p: &NamedPsk| p.name == name) {
            return Err(format!("{PSK_FILE}: name given twice"));
        }
        out.push(NamedPsk { name, psk });
    }
    Ok(out)
}

fn bind(identities: Vec<Identity>, psks: Vec<NamedPsk>) -> Result<Loaded, String> {
    if identities.len() != psks.len() {
        return Err(format!(
            "{FILE_VAR} and {PSK_FILE} must list the same identities"
        ));
    }
    for identity in &identities {
        let Some(psk) = psks.iter().find(|p| p.name == identity.name) else {
            return Err(format!(
                "{PSK_FILE}: missing the pairing secret for an identity"
            ));
        };
        let got = credential_hash(&psk.psk.to_hex());
        if !ct_eq(got.as_bytes(), identity.hash.as_bytes()) {
            return Err("an identity hash does not match its pairing secret".into());
        }
    }
    for psk in &psks {
        if !identities.iter().any(|id| id.name == psk.name) {
            return Err(format!("{PSK_FILE}: pairing secret has no identity"));
        }
    }
    Ok(Loaded { identities, psks })
}

pub fn valid_env_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Constant-time match of a presented hash. Every identity is compared.
/// `psk_name` must be the name the handshake proved.
pub fn match_identity<'a>(
    identities: &'a [Identity],
    psk_name: &str,
    presented_hash: &str,
) -> Result<&'a Identity, &'static str> {
    if !hex64(presented_hash) {
        return Err("unknown identity");
    }
    let mut found = None;
    let mut hits = 0u32;
    for identity in identities {
        if ct_eq(identity.hash.as_bytes(), presented_hash.as_bytes()) {
            hits += 1;
            found = Some(identity);
        }
    }
    if hits != 1 {
        return Err("unknown identity");
    }
    let identity = found.ok_or("unknown identity")?;
    if identity.name != psk_name {
        return Err("unknown identity");
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use super::*;
    use crate::testutil::temp_dir;

    fn write_private(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("create");
        file.write_all(bytes).expect("write");
    }

    #[test]
    fn omitted_permission_is_approval_and_the_hash_must_match() {
        let root = temp_dir("ids");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let psk = Psk::generate();
        let hex = psk.to_hex();
        let hash = credential_hash(&hex);
        let id_path = root.join("identities.json");
        write_private(
            &id_path,
            format!(
                r#"{{"version":1,"identities":[{{"name":"ci","credential_hash":"{hash}","grants":[{{"secret":"NPM_TOKEN"}}]}}]}}"#
            )
            .as_bytes(),
        );
        let creds = root.join("creds");
        std::fs::create_dir(&creds).expect("creds");
        std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        write_private(
            &creds.join(PSK_FILE),
            format!(r#"{{"ci":"{hex}"}}"#).as_bytes(),
        );
        let loaded = load(Some(id_path.as_os_str()), &creds)
            .expect("load")
            .expect("some");
        assert_eq!(
            loaded.identities[0].permission("NPM_TOKEN"),
            Some(Permission::Approval)
        );
        assert!(match_identity(&loaded.identities, "ci", &hash).is_ok());
        assert!(match_identity(&loaded.identities, "other", &hash).is_err());
        assert!(match_identity(&loaded.identities, "ci", &"ab".repeat(32)).is_err());

        // The pairing secrets may be sealed instead.
        std::fs::remove_file(creds.join(PSK_FILE)).expect("rm");
        let key = crate::sealed::SealKey::generate();
        crate::testutil::seal_file(
            &creds,
            &key,
            PSK_FILE,
            format!(r#"{{"ci":"{hex}"}}"#).as_bytes(),
        );
        let sealed = load(Some(id_path.as_os_str()), &creds)
            .expect("load sealed")
            .expect("some");
        assert!(sealed.psks[0].psk == psk);
        std::fs::remove_file(creds.join(crate::sealed::KEY_FILE)).expect("rm key");
        let err = match load(Some(id_path.as_os_str()), &creds) {
            Ok(_) => panic!("opened without seal_key"),
            Err(err) => err,
        };
        assert!(err.contains("seal_key: missing"), "{err}");
        assert!(!err.contains(&hex), "{err}");
    }
}
