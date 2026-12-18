//! Identity records for `boopie run --secret`, `secrets` and `secret read`.
//!
//! `BOOPIE_IDENTITIES_FILE` stores names, SHA-256 hashes, and grants. It does
//! not store the pairing secret. That secret lives in `identity_psks.json` in
//! the credentials directory, because the relay handshake needs it on both
//! sides, the same way `psks.json` does. A request presents the hash and the
//! broker compares it, in constant time, with every identity.
//!
//! An identity may also have bundles: named sets of its granted secrets,
//! each set as a variable, released together under one approval.

use std::ffi::OsStr;
use std::path::Path;

use ap_client::Psk;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::canary::Canary;
use crate::permission::Permission;
use crate::safe_file::{self, ReadFile};
use crate::secret_protocol::{
    ListedBundle, ListedSecret, Listing, MAX_BUNDLES, MAX_GRANTS, MAX_NAMES, Mapping, check_mapping,
};
use crate::secrets::{self, NamedPsk};
use crate::util::ct_eq;

pub const FILE_VAR: &str = "BOOPIE_IDENTITIES_FILE";
pub const PSK_FILE: &str = "identity_psks.json";

const MAX_FILE: u64 = 64 * 1024;
const MAX_IDENTITIES: usize = 200;
const VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityGrant {
    pub secret: String,
    pub two_person: bool,
    pub step_up: bool,
    /// Broker-local store alias. Only an omitted scope uses the default.
    pub scope: Option<String>,
    pub permission: Permission,
    /// Opt in to requesting a one-time stdout disclosure, never automatic.
    pub readable: bool,
    pub canary: Option<Canary>,
}

/// Secrets released together. Every member is a secret this identity has a
/// grant for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub name: String,
    pub secrets: Vec<Mapping>,
    /// Can only make the bundle stricter than its members.
    pub permission: Option<Permission>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub hash: String,
    pub grants: Vec<IdentityGrant>,
    pub bundles: Vec<Bundle>,
}

impl IdentityGrant {
    pub(crate) fn effective(&self) -> Permission {
        if self.two_person || self.step_up {
            self.permission.stricter(Permission::Approval)
        } else {
            self.permission
        }
    }
}

impl Identity {
    pub fn requires_two(&self, secrets: &[Mapping]) -> bool {
        self.grants
            .iter()
            .any(|g| g.two_person && secrets.iter().any(|m| m.secret == g.secret))
    }

    pub fn grant(&self, secret: &str) -> Option<&IdentityGrant> {
        self.grants.iter().find(|grant| grant.secret == secret)
    }

    pub fn permission(&self, secret: &str) -> Option<Permission> {
        self.grant(secret).map(IdentityGrant::effective)
    }

    pub fn may_request_read(&self, secret: &str) -> bool {
        self.grants.iter().any(|grant| {
            grant.secret == secret && grant.readable && grant.permission != Permission::Never
        })
    }

    /// Match configured secret names, never the requested environment aliases.
    /// A single request triggers once, with kill taking precedence over alert.
    pub(crate) fn canary<'a>(
        &self,
        names: impl Iterator<Item = &'a str>,
    ) -> Option<(Canary, &str)> {
        let mut hit = None;
        for name in names {
            if let Some(grant) = self.grants.iter().find(|g| g.secret == name)
                && let Some(action) = grant.canary
            {
                hit = Some((action, grant.secret.as_str()));
                if action == Canary::Kill {
                    break;
                }
            }
        }
        hit
    }

    pub fn bundle(&self, name: &str) -> Option<&Bundle> {
        self.bundles.iter().find(|bundle| bundle.name == name)
    }

    /// The strictest of the members' grants and the bundle's own
    /// permission. A member with no grant makes the bundle `never`.
    pub fn bundle_permission(&self, bundle: &Bundle) -> Permission {
        bundle.secrets.iter().fold(
            bundle.permission.unwrap_or(Permission::Always),
            |acc, member| {
                acc.stricter(self.permission(&member.secret).unwrap_or(Permission::Never))
            },
        )
    }

    /// What `boopie secrets` shows: names and permissions, never values.
    /// Grants and bundles that are `never` are left out.
    pub fn listing(&self) -> Listing {
        let secrets = self
            .grants
            .iter()
            .filter(|grant| grant.permission != Permission::Never)
            .map(|grant| ListedSecret {
                name: grant.secret.clone(),
                permission: grant.effective(),
            })
            .collect();
        let bundles = self
            .bundles
            .iter()
            .map(|bundle| ListedBundle {
                name: bundle.name.clone(),
                permission: self.bundle_permission(bundle),
                secrets: bundle.secrets.clone(),
            })
            .filter(|bundle| bundle.permission != Permission::Never)
            .collect();
        Listing { secrets, bundles }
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
    #[serde(default)]
    two_person: Vec<String>,
    #[serde(default)]
    step_up: Vec<String>,
    identities: Vec<RawIdentity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIdentity {
    name: String,
    credential_hash: String,
    grants: Vec<RawGrant>,
    #[serde(default)]
    bundles: Vec<RawBundle>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBundle {
    name: String,
    secrets: Vec<RawMember>,
    #[serde(default)]
    permission: Option<Permission>,
}

/// `"NAME"` sets the secret as a variable of the same name.
/// `{"env": "VAR", "secret": "NAME"}` sets it as `VAR`.
#[derive(Deserialize)]
#[serde(untagged)]
enum RawMember {
    Same(String),
    Mapped(Mapping),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGrant {
    secret: String,
    // Reject explicit null rather than silently choosing the default store.
    #[serde(default, deserialize_with = "parse_scope")]
    scope: Option<String>,
    #[serde(default, deserialize_with = "crate::canary::parse")]
    canary: Option<Canary>,
    /// Omitted grants are `approval`, not `always`.
    #[serde(default)]
    permission: Option<Permission>,
    #[serde(default)]
    readable: bool,
}

pub(crate) fn valid_scope(alias: &str) -> bool {
    alias.len() <= 32 && secrets::valid_name(alias)
}

fn parse_scope<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    let alias = String::deserialize(de)?;
    if !valid_scope(&alias) {
        return Err(serde::de::Error::custom("invalid secret scope"));
    }
    Ok(Some(alias))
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
    let names = |field: &str, values: Vec<String>| {
        let mut names = std::collections::HashSet::new();
        for name in values {
            if !valid_env_name(&name) || !names.insert(name) {
                return Err(format!("{FILE_VAR}: invalid or duplicate {field} secret"));
            }
        }
        Ok(names)
    };
    let two_person = names("two_person", raw.two_person)?;
    let step_up = names("step_up", raw.step_up)?;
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
                two_person: two_person.contains(&grant.secret),
                step_up: step_up.contains(&grant.secret),
                secret: grant.secret,
                scope: grant.scope,
                canary: grant.canary,
                permission: grant.permission.unwrap_or(Permission::Approval),
                readable: grant.readable,
            });
        }
        let bundles = parse_bundles(raw.bundles, &grants)?;
        out.push(Identity {
            name: raw.name,
            hash: raw.credential_hash,
            grants,
            bundles,
        });
    }
    for (field, names) in [("two_person", two_person), ("step_up", step_up)] {
        if names
            .iter()
            .any(|name| !out.iter().any(|id| id.permission(name).is_some()))
        {
            return Err(format!("{FILE_VAR}: {field} secret has no grant"));
        }
    }
    Ok(out)
}

fn parse_bundles(raw: Vec<RawBundle>, grants: &[IdentityGrant]) -> Result<Vec<Bundle>, String> {
    if raw.len() > MAX_BUNDLES {
        return Err(format!(
            "{FILE_VAR}: at most {MAX_BUNDLES} bundles for one identity"
        ));
    }
    let mut out: Vec<Bundle> = Vec::new();
    for bundle in raw {
        if !secrets::valid_name(&bundle.name) {
            return Err(format!(
                "{FILE_VAR}: bundle names must be 1-64 of A-Z a-z 0-9 . _ - and start with a letter or digit"
            ));
        }
        if out.iter().any(|b| b.name == bundle.name) {
            return Err(format!("{FILE_VAR}: bundle {:?} given twice", bundle.name));
        }
        if bundle.secrets.is_empty() || bundle.secrets.len() > MAX_NAMES {
            return Err(format!(
                "{FILE_VAR}: bundle {:?} must have 1 to {MAX_NAMES} secrets",
                bundle.name
            ));
        }
        let members: Vec<_> = bundle
            .secrets
            .into_iter()
            .map(|member| match member {
                RawMember::Same(name) => Mapping::same(&name),
                RawMember::Mapped(mapping) => mapping,
            })
            .collect();
        check_mapping(&members)
            .map_err(|err| format!("{FILE_VAR}: bundle {:?}: {err}", bundle.name))?;
        for member in &members {
            if !grants.iter().any(|g| g.secret == member.secret) {
                return Err(format!(
                    "{FILE_VAR}: bundle {:?} names {:?}, which this identity has no grant for",
                    bundle.name, member.secret
                ));
            }
        }
        out.push(Bundle {
            name: bundle.name,
            secrets: members,
            permission: bundle.permission,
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
    fn two_person_names_apply_to_every_identity_without_granting_access() {
        use serde_json::json;
        let mut file = json!({"version":1, "two_person":["KEY"], "identities":[
            {"name":"one","credential_hash":"a".repeat(64),"grants":[{"secret":"KEY","permission":"always"}]},
            {"name":"two","credential_hash":"b".repeat(64),"grants":[{"secret":"KEY","permission":"never"}]}
        ]});
        let ids = parse_identities(file.to_string().as_bytes()).expect("identities");
        assert!(
            ids.iter()
                .all(|id| id.requires_two(&[Mapping::same("KEY")]))
        );
        assert_eq!(ids[0].listing().secrets[0].permission, Permission::Approval);
        assert!(ids[1].listing().secrets.is_empty());
        assert_eq!(ids[1].permission("KEY"), Some(Permission::Never));
        file["two_person"] = json!([]);
        file["step_up"] = json!(["KEY"]);
        let ids = parse_identities(file.to_string().as_bytes()).expect("step-up identities");
        assert!(ids.iter().all(|id| id.grants[0].step_up));
        assert_eq!(ids[0].listing().secrets[0].permission, Permission::Approval);
        assert_eq!(ids[1].permission("KEY"), Some(Permission::Never));
        for invalid in [
            json!(["KEY", "KEY"]),
            json!(["missing"]),
            json!(["bad name"]),
            json!(null),
        ] {
            for field in ["two_person", "step_up"] {
                file[field] = invalid.clone();
                assert!(parse_identities(file.to_string().as_bytes()).is_err());
                file[field] = json!([]);
            }
        }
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

    fn parse_one(grants: &str, bundles: &str) -> Result<Identity, String> {
        let hash = "ab".repeat(32);
        let text = format!(
            r#"{{"version":1,"identities":[{{"name":"ci","credential_hash":"{hash}","grants":{grants},"bundles":{bundles}}}]}}"#
        );
        parse_identities(text.as_bytes()).map(|mut ids| ids.remove(0))
    }

    #[test]
    fn canaries_are_strict_and_not_disclosed_in_listings() {
        let id = parse_one(
            r#"[{"secret":"KEY","canary":"alert"},{"secret":"TOKEN","canary":"kill"}]"#,
            "[]",
        )
        .expect("decoys");
        assert_eq!(
            id.canary(["KEY", "TOKEN"].into_iter()),
            Some((Canary::Kill, "TOKEN"))
        );
        assert_eq!(
            id.listing(),
            parse_one(r#"[{"secret":"KEY"},{"secret":"TOKEN"}]"#, "[]")
                .expect("ordinary")
                .listing()
        );
        for bad in ["null", "true", r#""misplaced-value""#] {
            let err = parse_one(&format!(r#"[{{"secret":"KEY","canary":{bad}}}]"#), "[]")
                .expect_err("bad action");
            assert!(!err.contains("misplaced-value"));
        }
    }

    const GRANTS: &str = r#"[{"secret":"NPM_TOKEN","permission":"always"},
        {"secret":"DEPLOY_KEY","permission":"approval"},
        {"secret":"OLD_KEY","permission":"never"}]"#;

    #[test]
    fn stdout_requires_a_boolean_opt_in_and_never_still_wins() {
        let id = parse_one(
            r#"[
            {"secret":"DEFAULT","permission":"always"},
            {"secret":"OFF","readable":false},
            {"secret":"BLOCKED","permission":"never","readable":true},
            {"secret":"ON","readable":true},
            {"secret":"AUTO","permission":"always","readable":true}
        ]"#,
            "[]",
        )
        .expect("grants");
        for name in ["DEFAULT", "OFF", "BLOCKED", "ABSENT"] {
            assert!(!id.may_request_read(name));
        }
        assert!(id.may_request_read("ON") && id.may_request_read("AUTO"));
        assert_eq!(id.permission("AUTO"), Some(Permission::Always));
        for bad in ["1", "null", r#""token-canary""#, "true,\"readable\":false"] {
            let grant = format!(r#"[{{"secret":"KEY","readable":{bad}}}]"#);
            assert!(parse_one(&grant, "[]").is_err_and(|e| !e.contains("token-canary")));
        }
    }

    #[test]
    fn scopes_are_grant_only_and_cannot_make_a_name_ambiguous() {
        let grants = r#"[{"secret":"KEY","scope":"build"},{"secret":"OTHER"}]"#;
        let id = parse_one(grants, "[]").expect("mixed grants");
        assert_eq!(id.grants[0].scope.as_deref(), Some("build"));
        assert_eq!(id.grants[1].scope, None);
        assert!(
            !serde_json::to_string(&id.listing())
                .expect("listing")
                .contains("build")
        );
        for bad in [
            r#"[{"secret":"KEY","scope":"build"},{"secret":"KEY","scope":"publish"}]"#,
            r#"[{"secret":"KEY","scope":null}]"#,
            r#"[{"secret":"KEY","scope":""}]"#,
            r#"[{"secret":"KEY","scope":"canary invalid"}]"#,
            r#"[{"secret":"KEY","scope":"01234567-89ab-cdef-0123-456789abcdef"}]"#,
        ] {
            let err = parse_one(bad, "[]").expect_err("bad scope");
            assert!(!err.contains("canary") && !err.contains("01234567"));
        }
        assert!(
            parse_one(
                grants,
                r#"[{"name":"test","secrets":[{"env":"A","secret":"KEY","scope":"publish"}]}]"#
            )
            .is_err()
        );
    }

    #[test]
    fn a_bundle_is_as_strict_as_its_strictest_member() {
        let id = parse_one(
            GRANTS,
            r#"[{"name":"publish","secrets":["NPM_TOKEN"]},
                {"name":"deploy","secrets":["NPM_TOKEN",{"env":"KEY","secret":"DEPLOY_KEY"}]},
                {"name":"legacy","secrets":["NPM_TOKEN","OLD_KEY"]},
                {"name":"careful","secrets":["NPM_TOKEN"],"permission":"approval"},
                {"name":"loose","secrets":["DEPLOY_KEY"],"permission":"always"}]"#,
        )
        .expect("parse");
        let perm = |name: &str| id.bundle_permission(id.bundle(name).expect("bundle"));
        assert_eq!(perm("publish"), Permission::Always);
        assert_eq!(perm("deploy"), Permission::Approval);
        assert_eq!(perm("legacy"), Permission::Never);
        // Its own permission can tighten a bundle, and cannot loosen one.
        assert_eq!(perm("careful"), Permission::Approval);
        assert_eq!(perm("loose"), Permission::Approval);
        let deploy = id.bundle("deploy").expect("deploy");
        assert_eq!(
            deploy.secrets,
            vec![
                Mapping::same("NPM_TOKEN"),
                Mapping {
                    env: "KEY".into(),
                    secret: "DEPLOY_KEY".into()
                }
            ]
        );

        let listing = id.listing();
        let names: Vec<_> = listing.secrets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["NPM_TOKEN", "DEPLOY_KEY"]);
        let bundles: Vec<_> = listing.bundles.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(bundles, ["publish", "deploy", "careful", "loose"]);
        assert_eq!(listing.bundles[1].permission, Permission::Approval);
    }

    #[test]
    fn a_bundle_cannot_set_reserved_variables() {
        for env in ["HTTP_PROXY", "http_proxy", "BOOPIE_SESSION", "PATH"] {
            let bundles = serde_json::json!([{
                "name": "publish", "secrets": [{"env": env, "secret": "NPM_TOKEN"}]
            }]);
            assert!(parse_one(GRANTS, &bundles.to_string()).is_err_and(|e| e.contains("reserved")));
        }
    }

    #[test]
    fn a_bundle_names_only_granted_secrets_and_each_variable_once() {
        assert!(parse_one(GRANTS, "[]").expect("none").bundles.is_empty());
        for bad in [
            r#"[{"name":"x","secrets":["MISSING"]}]"#,
            r#"[{"name":"x","secrets":[]}]"#,
            r#"[{"name":"x","secrets":["NPM_TOKEN",{"env":"NPM_TOKEN","secret":"DEPLOY_KEY"}]}]"#,
            r#"[{"name":"x","secrets":["NPM_TOKEN"]},{"name":"x","secrets":["NPM_TOKEN"]}]"#,
            r#"[{"name":"no spaces","secrets":["NPM_TOKEN"]}]"#,
            r#"[{"name":"x","secrets":[{"env":"1BAD","secret":"NPM_TOKEN"}]}]"#,
            r#"[{"name":"x","secrets":[{"env":"A","secret":"NPM_TOKEN","value":"v"}]}]"#,
            r#"[{"name":"x","secrets":["NPM_TOKEN"],"extra":true}]"#,
        ] {
            assert!(parse_one(GRANTS, bad).is_err(), "{bad}");
        }
    }
}
