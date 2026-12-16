//! Identity credentials for `boopie run --secret`.
//!
//! The server mints a token, shows it once, and stores only its SHA-256.
//! The token is `boopie_pat_<64 hex>_<broker fingerprint>`. The fingerprint
//! is what the client pins. The relay speaks Noise NNpsk2 and has no static
//! key pattern, so identity clients open that handshake with a public channel
//! key ([`channel_psk`]) addressed only at the pinned fingerprint, then
//! present the secret half inside the channel. The channel key is not an
//! identity and is not written down.
//!
//! `identity_psks.json` is not read. If it is still in the credentials
//! directory the process refuses to start.

use std::fs::File;
use std::path::Path;

use ap_client::{IdentityFingerprint, Psk};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::permission::Permission;
use crate::safe_file::{self, ReadFile};
use crate::secrets;
use crate::util::{ct_eq, random_hex, unix_now};

pub const FILE_VAR: &str = "BOOPIE_IDENTITIES_FILE";
pub const PSK_FILE: &str = "identity_psks.json";
/// Handshake name for every identity client. Not an identity, and not a
/// requester in `psks.json`.
pub const CHANNEL_NAME: &str = "identity-channel";
pub const TOKEN_PREFIX: &str = "boopie_pat_";

const LOCK_NAME: &str = "identities.lock";
const MAX_FILE: u64 = 64 * 1024;
const MAX_IDENTITIES: usize = 200;
const MAX_GRANTS: usize = 64;
const VERSION: u32 = 2;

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
    pub created_unix: u64,
    pub expires_unix: Option<u64>,
    pub revoked: bool,
}

impl Identity {
    pub fn record(
        name: impl Into<String>,
        hash: impl Into<String>,
        grants: Vec<IdentityGrant>,
    ) -> Self {
        Self {
            name: name.into(),
            hash: hash.into(),
            grants,
            created_unix: 0,
            expires_unix: None,
            revoked: false,
        }
    }

    pub fn permission(&self, secret: &str) -> Option<Permission> {
        self.grants
            .iter()
            .find(|grant| grant.secret == secret)
            .map(|grant| grant.permission)
    }

    fn view(&self) -> IdentityView {
        IdentityView {
            name: self.name.clone(),
            created_unix: self.created_unix,
            expires_unix: self.expires_unix,
            revoked: self.revoked,
            grants: self.grants.clone(),
        }
    }
}

/// What the page and `identity list` may show. Never a token or its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityView {
    pub name: String,
    pub created_unix: u64,
    pub expires_unix: Option<u64>,
    pub revoked: bool,
    pub grants: Vec<IdentityGrant>,
}

/// Result of checking a presented secret. The hash is the stored verifier,
/// not the token.
pub enum TokenMatch {
    Active(Identity),
    Revoked { name: String, hash: String },
    Expired { name: String, hash: String },
    Unknown,
}

pub struct Minted {
    pub token: Zeroizing<String>,
    pub name: String,
}

impl std::fmt::Debug for Minted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Minted").field("name", &self.name).finish()
    }
}

/// The secret half of a token and the broker fingerprint it pins.
pub struct ParsedToken {
    pub secret: Zeroizing<String>,
    pub fingerprint: IdentityFingerprint,
}

impl std::fmt::Debug for ParsedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedToken")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// SHA-256 of the 64-character secret, lowercase hex.
pub fn credential_hash(secret_hex: &str) -> String {
    hex::encode(Sha256::digest(secret_hex.as_bytes()))
}

/// Public NNpsk2 key for the identity channel. Both sides can derive it.
/// It authenticates nothing; the client pins the broker fingerprint and the
/// token inside the channel is the credential.
pub fn channel_psk() -> Psk {
    let dig = Sha256::digest(b"boopie-identity-channel-v1");
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&dig);
    Psk::from_bytes(bytes)
}

pub fn format_token(secret_hex: &str, fingerprint_hex: &str) -> String {
    format!("{TOKEN_PREFIX}{secret_hex}_{fingerprint_hex}")
}

pub fn parse_token(text: &str) -> Result<ParsedToken, &'static str> {
    let Some(rest) = text.strip_prefix(TOKEN_PREFIX) else {
        return Err("not an identity token");
    };
    let Some((secret, fingerprint)) = rest.split_once('_') else {
        return Err("not an identity token");
    };
    if !hex64(secret) || !hex64(fingerprint) {
        return Err("not an identity token");
    }
    let fingerprint =
        IdentityFingerprint::from_hex(fingerprint).map_err(|_| "not an identity token")?;
    Ok(ParsedToken {
        secret: Zeroizing::new(secret.to_owned()),
        fingerprint,
    })
}

/// The client may open a channel only to this fingerprint.
pub fn accept_broker(token: &ParsedToken, broker: IdentityFingerprint) -> Result<(), &'static str> {
    if token.fingerprint != broker {
        return Err("the broker fingerprint does not match this token");
    }
    Ok(())
}

pub fn valid_env_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// `Ok` when the legacy raw-secret file is absent. Any other presence,
/// including a symlink, refuses startup.
pub fn refuse_legacy(creds: &Path) -> Result<(), String> {
    let path = creds.join(PSK_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("{PSK_FILE}: cannot stat ({})", err.kind())),
        Ok(_) => Err(format!(
            "{PSK_FILE} is still present. Identity credentials are minted by the server and only a hash is stored. Mint a replacement with `aac-broker identity mint`, replace {FILE_VAR}, delete {PSK_FILE}, and start again."
        )),
    }
}

/// File-backed store, or an in-memory one used by tests.
pub struct Store {
    dir: Option<std::os::fd::OwnedFd>,
    file_name: String,
    identities: Vec<Identity>,
}

impl Store {
    pub fn memory(identities: Vec<Identity>) -> Self {
        Self {
            dir: None,
            file_name: String::new(),
            identities,
        }
    }

    /// `None` when `BOOPIE_IDENTITIES_FILE` is unset: secret injection stays off.
    pub fn open_env(path: Option<&std::ffi::OsStr>) -> Result<Option<Self>, String> {
        let Some(path) = path.filter(|p| !p.is_empty()) else {
            return Ok(None);
        };
        Self::open(Path::new(path)).map(Some)
    }

    pub fn open(path: &Path) -> Result<Self, String> {
        if !path.is_absolute() {
            return Err(format!("{FILE_VAR} must be an absolute path"));
        }
        let Some(parent) = path.parent() else {
            return Err(format!("{FILE_VAR} must be a file path"));
        };
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Err(format!("{FILE_VAR}: file name is not UTF-8"));
        };
        if name == PSK_FILE || name == LOCK_NAME || name.starts_with('.') {
            return Err(format!("{FILE_VAR}: that file name is reserved"));
        }
        let dir = safe_file::open_dir(parent)?;
        let mut store = Self {
            dir: Some(dir),
            file_name: name.to_owned(),
            identities: Vec::new(),
        };
        store.reload()?;
        Ok(store)
    }

    pub fn names(&mut self) -> Result<Vec<String>, String> {
        self.reload_shared()?;
        Ok(self.identities.iter().map(|id| id.name.clone()).collect())
    }

    pub fn list(&mut self) -> Result<Vec<IdentityView>, String> {
        self.reload_shared()?;
        let mut views: Vec<_> = self.identities.iter().map(Identity::view).collect();
        views.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(views)
    }

    pub fn authenticate(&mut self, presented: &str, now: u64) -> Result<TokenMatch, String> {
        self.reload_shared()?;
        Ok(self.classify(presented, now))
    }

    pub fn mint(
        &mut self,
        name: &str,
        grants: Vec<IdentityGrant>,
        expires_unix: Option<u64>,
        fingerprint_hex: &str,
        now: u64,
    ) -> Result<Minted, String> {
        check_name(name)?;
        check_grants(&grants)?;
        if !hex64(fingerprint_hex) {
            return Err("broker fingerprint must be 64 lowercase hex characters".into());
        }
        if let Some(exp) = expires_unix
            && exp <= now
        {
            return Err("expiry must be in the future".into());
        }
        let mut secret = Zeroizing::new(random_hex(32));
        let hash = credential_hash(&secret);
        let token = Zeroizing::new(format_token(&secret, fingerprint_hex));
        secret.zeroize();
        let record = Identity {
            name: name.to_owned(),
            hash,
            grants,
            created_unix: now,
            expires_unix,
            revoked: false,
        };
        self.mutate(|identities| {
            if identities.len() >= MAX_IDENTITIES {
                return Err(format!("{FILE_VAR}: too many identities"));
            }
            if identities.iter().any(|id| id.name == record.name) {
                return Err(format!("{FILE_VAR}: name {:?} already exists", record.name));
            }
            if identities.iter().any(|id| id.hash == record.hash) {
                return Err(format!("{FILE_VAR}: credential hash given twice"));
            }
            identities.push(record);
            Ok(())
        })?;
        Ok(Minted {
            token,
            name: name.to_owned(),
        })
    }

    /// New secret, same name, grants and expiry. The previous token no longer matches.
    pub fn rotate(
        &mut self,
        name: &str,
        fingerprint_hex: &str,
        now: u64,
    ) -> Result<Minted, String> {
        check_name(name)?;
        if !hex64(fingerprint_hex) {
            return Err("broker fingerprint must be 64 lowercase hex characters".into());
        }
        let mut secret = Zeroizing::new(random_hex(32));
        let hash = credential_hash(&secret);
        let token = Zeroizing::new(format_token(&secret, fingerprint_hex));
        secret.zeroize();
        self.mutate(|identities| {
            if identities
                .iter()
                .any(|id| id.name != name && id.hash == hash)
            {
                return Err(format!("{FILE_VAR}: credential hash given twice"));
            }
            let Some(identity) = identities.iter_mut().find(|id| id.name == name) else {
                return Err(format!("{FILE_VAR}: no identity named {name}"));
            };
            identity.hash = hash;
            identity.created_unix = now;
            identity.revoked = false;
            Ok(())
        })?;
        Ok(Minted {
            token,
            name: name.to_owned(),
        })
    }

    /// True when this call changed a live identity to revoked.
    pub fn revoke(&mut self, name: &str) -> Result<bool, String> {
        check_name(name)?;
        self.mutate(|identities| {
            let Some(identity) = identities.iter_mut().find(|id| id.name == name) else {
                return Err(format!("{FILE_VAR}: no identity named {name}"));
            };
            let changed = !identity.revoked;
            identity.revoked = true;
            Ok(changed)
        })
    }

    fn classify(&self, presented: &str, now: u64) -> TokenMatch {
        let hashed = credential_hash(presented);
        let mut hits = 0u32;
        let mut found = 0usize;
        for (i, identity) in self.identities.iter().enumerate() {
            if ct_eq(identity.hash.as_bytes(), hashed.as_bytes()) {
                hits = hits.wrapping_add(1);
                found = i;
            }
        }
        if hits != 1 {
            return TokenMatch::Unknown;
        }
        let identity = &self.identities[found];
        if identity.revoked {
            return TokenMatch::Revoked {
                name: identity.name.clone(),
                hash: identity.hash.clone(),
            };
        }
        if identity.expires_unix.is_some_and(|exp| now >= exp) {
            return TokenMatch::Expired {
                name: identity.name.clone(),
                hash: identity.hash.clone(),
            };
        }
        TokenMatch::Active(identity.clone())
    }

    fn reload_shared(&mut self) -> Result<(), String> {
        let _lock = acquire(self.dir.as_ref())?;
        if self.dir.is_some() {
            self.reload()?;
        }
        Ok(())
    }

    fn mutate<T>(
        &mut self,
        f: impl FnOnce(&mut Vec<Identity>) -> Result<T, String>,
    ) -> Result<T, String> {
        let _lock = acquire(self.dir.as_ref())?;
        if self.dir.is_some() {
            self.reload()?;
        }
        let result = f(&mut self.identities)?;
        if self.dir.is_some() {
            self.persist()?;
        }
        Ok(result)
    }

    fn reload(&mut self) -> Result<(), String> {
        let Some(dir) = self.dir.as_ref() else {
            return Ok(());
        };
        match safe_file::read_in_dir(dir, &self.file_name, MAX_FILE)? {
            ReadFile::Missing => {
                self.identities.clear();
                Ok(())
            }
            ReadFile::Bytes(bytes) => {
                self.identities = parse_identities(&bytes)?;
                Ok(())
            }
            ReadFile::Skip(why) => Err(format!("{FILE_VAR}: refused ({why})")),
        }
    }

    fn persist(&self) -> Result<(), String> {
        let Some(dir) = self.dir.as_ref() else {
            return Ok(());
        };
        let raw = RawFile {
            version: VERSION,
            identities: self
                .identities
                .iter()
                .map(|id| RawIdentity {
                    name: id.name.clone(),
                    credential_hash: id.hash.clone(),
                    created_unix: id.created_unix,
                    expires_unix: id.expires_unix,
                    revoked: id.revoked,
                    grants: id
                        .grants
                        .iter()
                        .map(|g| RawGrant {
                            secret: g.secret.clone(),
                            permission: Some(g.permission),
                        })
                        .collect(),
                })
                .collect(),
        };
        let mut bytes =
            serde_json::to_vec_pretty(&raw).map_err(|_| format!("{FILE_VAR}: cannot encode"))?;
        bytes.push(b'\n');
        let wrote = safe_file::write_in_dir(dir, &self.file_name, &bytes);
        bytes.zeroize();
        wrote
    }
}

fn acquire(dir: Option<&std::os::fd::OwnedFd>) -> Result<Option<File>, String> {
    match dir {
        Some(dir) => Ok(Some(safe_file::lock_exclusive(dir, LOCK_NAME)?)),
        None => Ok(None),
    }
}

fn check_name(name: &str) -> Result<(), String> {
    if name == CHANNEL_NAME || !secrets::valid_name(name) {
        return Err(format!(
            "{FILE_VAR}: names must be 1-64 of A-Z a-z 0-9 . _ - and start with a letter or digit"
        ));
    }
    Ok(())
}

fn check_grants(grants: &[IdentityGrant]) -> Result<(), String> {
    if grants.is_empty() {
        return Err(format!("{FILE_VAR}: an identity needs at least one grant"));
    }
    if grants.len() > MAX_GRANTS {
        return Err(format!("{FILE_VAR}: too many grants for one identity"));
    }
    for (i, grant) in grants.iter().enumerate() {
        if !valid_env_name(&grant.secret) {
            return Err(format!(
                "{FILE_VAR}: a secret name must be an environment variable name"
            ));
        }
        if grants[..i].iter().any(|prev| prev.secret == grant.secret) {
            return Err(format!("{FILE_VAR}: secret {:?} given twice", grant.secret));
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    version: u32,
    identities: Vec<RawIdentity>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIdentity {
    name: String,
    credential_hash: String,
    created_unix: u64,
    #[serde(default)]
    expires_unix: Option<u64>,
    #[serde(default)]
    revoked: bool,
    grants: Vec<RawGrant>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGrant {
    secret: String,
    #[serde(default)]
    permission: Option<Permission>,
}

#[derive(Deserialize)]
struct VersionOnly {
    version: u32,
}

fn parse_identities(bytes: &[u8]) -> Result<Vec<Identity>, String> {
    let version: VersionOnly = serde_json::from_slice(bytes).map_err(|e| {
        format!(
            "{FILE_VAR}: not the expected JSON (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    if version.version == 1 {
        return Err(format!(
            "{FILE_VAR}: version 1 stored hashes of pairing secrets. Mint new tokens (`aac-broker identity mint`) and replace this file with version 2. Delete {PSK_FILE} if it is still there."
        ));
    }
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
    if raw.identities.len() > MAX_IDENTITIES {
        return Err(format!("{FILE_VAR}: too many identities"));
    }
    let mut out = Vec::new();
    for raw in raw.identities {
        check_name(&raw.name)?;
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
        check_grants(
            &raw.grants
                .iter()
                .map(|g| IdentityGrant {
                    secret: g.secret.clone(),
                    permission: g.permission.unwrap_or(Permission::Approval),
                })
                .collect::<Vec<_>>(),
        )?;
        let grants = raw
            .grants
            .into_iter()
            .map(|g| IdentityGrant {
                secret: g.secret,
                permission: g.permission.unwrap_or(Permission::Approval),
            })
            .collect();
        out.push(Identity {
            name: raw.name,
            hash: raw.credential_hash,
            grants,
            created_unix: raw.created_unix,
            expires_unix: raw.expires_unix,
            revoked: raw.revoked,
        });
    }
    Ok(out)
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Days from now, capped so a form cannot ask for a far expiry.
pub fn expiry_from_days(now: u64, days: u64) -> Result<u64, String> {
    if !(1..=3650).contains(&days) {
        return Err("expiry must be 1 to 3650 days".into());
    }
    now.checked_add(days.saturating_mul(86_400))
        .ok_or_else(|| "expiry is out of range".into())
}

pub fn parse_permission(text: &str) -> Result<Permission, String> {
    match text {
        "always" => Ok(Permission::Always),
        "approval" | "" => Ok(Permission::Approval),
        "never" => Ok(Permission::Never),
        _ => Err("permission must be always, approval, or never".into()),
    }
}

/// `--grant NAME` or `--grant NAME=always|approval|never`.
pub fn parse_grant_spec(spec: &str) -> Result<IdentityGrant, String> {
    let (name, perm) = match spec.split_once('=') {
        Some((name, perm)) => (name, perm),
        None => (spec, "approval"),
    };
    if !valid_env_name(name) {
        return Err("--grant needs an environment variable name".into());
    }
    Ok(IdentityGrant {
        secret: name.to_owned(),
        permission: parse_permission(perm)?,
    })
}

pub fn now() -> u64 {
    unix_now()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::testutil::temp_dir;

    fn grant(secret: &str) -> IdentityGrant {
        IdentityGrant {
            secret: secret.into(),
            permission: Permission::Approval,
        }
    }

    #[test]
    fn a_minted_token_is_not_on_disk_and_rotate_replaces_it() {
        let root = temp_dir("ids");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let path = root.join("identities.json");
        let fp = "ab".repeat(32);
        let mut store = Store::open(&path).expect("open");
        let minted = store
            .mint("ci", vec![grant("NPM_TOKEN")], None, &fp, 1_700_000_000)
            .expect("mint");
        let token = minted.token.clone();
        let secret = parse_token(&token).expect("parse").secret;
        let disk = std::fs::read_to_string(&path).expect("read");
        assert!(disk.contains(&credential_hash(&secret)));
        assert!(!disk.contains(secret.as_str()));
        assert!(!disk.contains(token.as_str()));
        assert!(!disk.contains(TOKEN_PREFIX));
        assert!(matches!(
            store.authenticate(&secret, 1_700_000_000).expect("auth"),
            TokenMatch::Active(_)
        ));
        let again = store.mint("ci", vec![grant("NPM_TOKEN")], None, &fp, 1_700_000_000);
        assert!(again.is_err(), "name is not minted twice");

        let rotated = store.rotate("ci", &fp, 1_700_000_100).expect("rotate");
        assert_ne!(rotated.token.as_str(), token.as_str());
        let disk = std::fs::read_to_string(&path).expect("read");
        assert!(!disk.contains(secret.as_str()));
        assert!(!disk.contains(rotated.token.as_str()));
        assert!(matches!(
            store.authenticate(&secret, 1_700_000_100).expect("old"),
            TokenMatch::Unknown
        ));
        let new_secret = parse_token(&rotated.token).expect("parse").secret;
        assert!(matches!(
            store.authenticate(&new_secret, 1_700_000_100).expect("new"),
            TokenMatch::Active(_)
        ));
        assert!(store.revoke("ci").expect("revoke"));
        assert!(matches!(
            store
                .authenticate(&new_secret, 1_700_000_100)
                .expect("revoked"),
            TokenMatch::Revoked { .. }
        ));
        let listed = store.list().expect("list");
        assert_eq!(listed.len(), 1);
        assert!(listed[0].revoked);
        assert!(!format!("{listed:?}").contains(new_secret.as_str()));
    }

    #[test]
    fn expiry_and_a_wrong_fingerprint_are_refused() {
        let root = temp_dir("ids-exp");
        let path = root.join("identities.json");
        let fp = "cd".repeat(32);
        let mut store = Store::open(&path).expect("open");
        let minted = store
            .mint(
                "ci",
                vec![grant("NPM_TOKEN")],
                Some(1_700_000_050),
                &fp,
                1_700_000_000,
            )
            .expect("mint");
        let secret = parse_token(&minted.token).expect("parse").secret;
        assert!(matches!(
            store.authenticate(&secret, 1_700_000_049).expect("live"),
            TokenMatch::Active(_)
        ));
        assert!(matches!(
            store.authenticate(&secret, 1_700_000_050).expect("expired"),
            TokenMatch::Expired { .. }
        ));
        let token = parse_token(&minted.token).expect("parse");
        let other = IdentityFingerprint([2; 32]);
        assert!(accept_broker(&token, token.fingerprint).is_ok());
        assert!(accept_broker(&token, other).is_err());
        assert!(parse_token("boopie_pat_abcd").is_err());
    }

    #[test]
    fn version_1_and_a_legacy_psk_file_are_refused() {
        let root = temp_dir("ids-old");
        let path = root.join("identities.json");
        std::fs::write(
            &path,
            r#"{"version":1,"identities":[{"name":"ci","credential_hash":"aa","grants":[]}]}"#,
        )
        .expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let err = match Store::open(&path) {
            Err(err) => err,
            Ok(_) => panic!("version 1 must be refused"),
        };
        assert!(err.contains("version 1"), "{err}");

        let creds = temp_dir("creds-old");
        assert!(refuse_legacy(&creds).is_ok());
        std::fs::write(creds.join(PSK_FILE), "{}\n").expect("psk");
        let err = refuse_legacy(&creds).expect_err("legacy");
        assert!(err.contains(PSK_FILE), "{err}");
        assert!(!err.contains("secret-value"));
    }

    #[test]
    fn omitted_permission_is_approval() {
        let root = temp_dir("ids-perm");
        let path = root.join("identities.json");
        let hash = "ab".repeat(32);
        std::fs::write(
            &path,
            format!(
                r#"{{"version":2,"identities":[{{"name":"ci","credential_hash":"{hash}","created_unix":1,"grants":[{{"secret":"NPM_TOKEN"}}]}}]}}"#
            ),
        )
        .expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let mut store = Store::open(&path).expect("open");
        let listed = store.list().expect("list");
        assert_eq!(listed[0].grants[0].permission, Permission::Approval);
    }
}
