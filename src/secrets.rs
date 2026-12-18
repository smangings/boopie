//! The broker's credential files in `$CREDENTIALS_DIRECTORY` (a container
//! mount, or systemd `LoadCredential`): three it always needs, and one for
//! each notifier it uses. Each may be sealed instead (see `sealed`).
//!
//! Every parser here fails closed and never puts file content in an error:
//! serde's own messages can quote the offending value, so only the line and
//! column are reported.

use std::fmt;
use std::marker::PhantomData;
use std::path::Path;

use ap_client::{CredentialData, Psk};
use ap_proxy_protocol::IdentityKeyPair;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use zeroize::Zeroizing;

pub const ITEMS_FILE: &str = "items.json";
pub const NTFY_TOKEN_FILE: &str = "ntfy_token";
pub const SLACK_WEBHOOK_FILE: &str = "slack_webhook_url";
pub const IDENTITY_FILE: &str = "identity";
pub const PSKS_FILE: &str = "psks.json";

/// Largest credential file read, in bytes.
const MAX_FILE: u64 = 64 * 1024;

/// The one vault item the broker can release.
pub struct Item {
    pub id: String,
    pub label: String,
    username: Option<Zeroizing<String>>,
    password: Option<Zeroizing<String>>,
    totp: Option<Zeroizing<String>>,
    uri: Option<Zeroizing<String>>,
    notes: Option<Zeroizing<String>>,
}

impl Item {
    /// The credential as `aac run` receives it. `credential_id` is the item ID.
    pub fn credential(&self) -> CredentialData {
        let s = |v: &Option<Zeroizing<String>>| v.as_ref().map(|z| z.as_str().to_owned());
        CredentialData {
            username: s(&self.username),
            password: self.password.clone(),
            totp: s(&self.totp),
            uri: s(&self.uri),
            notes: s(&self.notes),
            credential_id: Some(self.id.clone()),
            domain: None,
        }
    }

    /// Names of the fields present, never their values.
    pub fn field_names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (name, v) in [
            ("username", &self.username),
            ("password", &self.password),
            ("totp", &self.totp),
            ("uri", &self.uri),
            ("notes", &self.notes),
        ] {
            if v.is_some() {
                out.push(name);
            }
        }
        out
    }

    #[cfg(test)]
    pub fn for_tests(id: &str, label: &str, password: &str) -> Self {
        Item {
            id: id.to_owned(),
            label: label.to_owned(),
            username: None,
            password: Some(Zeroizing::new(password.to_owned())),
            totp: None,
            uri: None,
            notes: None,
        }
    }
}

/// A requester's pre-shared key and the name it was issued under.
#[derive(Clone)]
pub struct NamedPsk {
    pub name: String,
    pub psk: Psk,
}

pub struct Secrets {
    pub item: Item,
    pub identity: IdentityKeyPair,
    pub psks: Vec<NamedPsk>,
}

/// Read and check the three files every broker needs. Any missing or
/// malformed file is an error. Notifier credentials are read on their own,
/// only for the notifiers in use.
pub fn load(dir: &Path) -> Result<Secrets, String> {
    let item = parse_items(&read(dir, ITEMS_FILE)?)?;
    let identity = parse_identity(&read(dir, IDENTITY_FILE)?)?;
    let psks = parse_psks(&read(dir, PSKS_FILE)?)?;
    Ok(Secrets {
        item,
        identity,
        psks,
    })
}

/// Legacy tokens keep their own file rules. The other implementations
/// share one private, single-line JSON format in both binaries.
pub fn load_notifier(dir: &Path, name: &str) -> Result<Zeroizing<String>, String> {
    use crate::safe_file::{self, ReadFile};
    match name {
        NTFY_TOKEN_FILE => return load_ntfy_token(dir),
        SLACK_WEBHOOK_FILE => return load_slack_webhook_url(dir),
        _ => crate::sealed::check_name(name)?,
    }
    const LIMIT: usize = 4096;
    let bytes = match crate::sealed::read_if_sealed(dir, name)? {
        Some(value) => value,
        None => {
            let fd = safe_file::open_dir(dir)?;
            match safe_file::read_in_dir(&fd, name, LIMIT as u64)? {
                ReadFile::Bytes(bytes) => Zeroizing::new(bytes),
                ReadFile::Missing => return Err(format!("{name}: missing")),
                ReadFile::Skip(why) => return Err(format!("{name}: refused ({why})")),
            }
        }
    };
    let line = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(&bytes);
    if bytes.len() > LIMIT || line.is_empty() || !line.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(format!(
            "{name}: expected one ASCII line, at most {LIMIT} bytes"
        ));
    }
    Ok(Zeroizing::new(String::from_utf8_lossy(line).into_owned()))
}

/// `ntfy_token`, when ntfy is a notifier.
pub fn load_ntfy_token(dir: &Path) -> Result<Zeroizing<String>, String> {
    parse_ntfy_token(&read(dir, NTFY_TOKEN_FILE)?)
}

/// `slack_webhook_url`, when Slack is a notifier.
pub fn load_slack_webhook_url(dir: &Path) -> Result<Zeroizing<String>, String> {
    parse_slack_webhook_url(&read(dir, SLACK_WEBHOOK_FILE)?)
}

/// One credential file: `<name>`, or `<name>.sealed` opened with `seal_key`.
fn read(dir: &Path, name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(bytes) = crate::sealed::read_if_sealed(dir, name)? {
        return Ok(bytes);
    }
    let path = dir.join(name);
    let meta = std::fs::metadata(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!("{name}: missing"),
        _ => format!("{name}: cannot read ({})", e.kind()),
    })?;
    if !meta.is_file() {
        return Err(format!("{name}: not a regular file"));
    }
    if meta.len() > MAX_FILE {
        return Err(format!("{name}: larger than {MAX_FILE} bytes"));
    }
    let bytes = std::fs::read(&path)
        .map(Zeroizing::new)
        .map_err(|e| format!("{name}: cannot read ({})", e.kind()))?;
    crate::sealed::refuse_sealed_text(name, &bytes)?;
    Ok(bytes)
}

fn json_error(file: &str, e: &serde_json::Error) -> String {
    format!(
        "{file}: not the expected JSON shape (line {}, column {})",
        e.line(),
        e.column()
    )
}

/// A JSON object read as a list, so duplicate keys are seen instead of the
/// last one silently winning.
pub(crate) struct Entries<V>(pub(crate) Vec<(String, V)>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for Entries<V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct EntriesVisitor<V>(PhantomData<V>);
        impl<'de, V: Deserialize<'de>> Visitor<'de> for EntriesVisitor<V> {
            type Value = Entries<V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entries<V>, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, V>()? {
                    out.push((k, v));
                }
                Ok(Entries(out))
            }
        }
        d.deserialize_map(EntriesVisitor(PhantomData))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawItem {
    label: String,
    fields: Entries<String>,
}

/// `items.json`: `{"<item id>": {"label": "...", "fields": {"password": "..."}}}`,
/// exactly one entry.
pub fn parse_items(bytes: &[u8]) -> Result<Item, String> {
    let entries: Entries<RawItem> =
        serde_json::from_slice(bytes).map_err(|e| json_error(ITEMS_FILE, &e))?;
    let mut entries = entries.0;
    if entries.len() != 1 {
        return Err(format!(
            "{ITEMS_FILE}: must hold exactly one item, found {}",
            entries.len()
        ));
    }
    let Some((id, raw)) = entries.pop() else {
        return Err(format!("{ITEMS_FILE}: empty"));
    };
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!(
            "{ITEMS_FILE}: item ID must be 1-64 letters, digits or '-'"
        ));
    }
    let label = raw.label;
    if label.trim().is_empty() || label.chars().count() > 128 || label.chars().any(char::is_control)
    {
        return Err(format!(
            "{ITEMS_FILE}: label must be 1-128 characters with no control characters"
        ));
    }
    let mut item = Item {
        id,
        label,
        username: None,
        password: None,
        totp: None,
        uri: None,
        notes: None,
    };
    if raw.fields.0.is_empty() {
        return Err(format!("{ITEMS_FILE}: fields is empty"));
    }
    for (name, value) in raw.fields.0 {
        let value = Zeroizing::new(value);
        if value.is_empty() {
            return Err(format!("{ITEMS_FILE}: field {name:?} is empty"));
        }
        let slot = match name.as_str() {
            "username" => &mut item.username,
            "password" => &mut item.password,
            "totp" => &mut item.totp,
            "uri" => &mut item.uri,
            "notes" => &mut item.notes,
            _ => {
                return Err(format!(
                    "{ITEMS_FILE}: unknown field name (allowed: username, password, totp, uri, notes)"
                ));
            }
        };
        if slot.is_some() {
            return Err(format!("{ITEMS_FILE}: field {name:?} given twice"));
        }
        *slot = Some(value);
    }
    Ok(item)
}

/// `ntfy_token`: the raw token, one trailing newline allowed.
pub fn parse_ntfy_token(bytes: &[u8]) -> Result<Zeroizing<String>, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| format!("{NTFY_TOKEN_FILE}: not UTF-8"))?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    let s = s.strip_suffix('\r').unwrap_or(s);
    if s.is_empty() || s.len() > 256 || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{NTFY_TOKEN_FILE}: must be one line of 1-256 visible ASCII characters"
        ));
    }
    Ok(Zeroizing::new(s.to_owned()))
}

/// `slack_webhook_url`: the incoming webhook's URL, one line of 1-2048
/// visible ASCII characters, one trailing newline allowed. Its shape
/// (`https://`, no user info) is checked where the notifier is built.
pub fn parse_slack_webhook_url(bytes: &[u8]) -> Result<Zeroizing<String>, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| format!("{SLACK_WEBHOOK_FILE}: not UTF-8"))?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    let s = s.strip_suffix('\r').unwrap_or(s);
    if s.is_empty() || s.len() > 2048 || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{SLACK_WEBHOOK_FILE}: must be one line of 1-2048 visible ASCII characters"
        ));
    }
    Ok(Zeroizing::new(s.to_owned()))
}

/// `identity`: lowercase hex of the COSE-encoded Ed25519 key, as
/// `aac-broker init-identity` prints it. Surrounding whitespace is ignored.
pub fn parse_identity(bytes: &[u8]) -> Result<IdentityKeyPair, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| format!("{IDENTITY_FILE}: not UTF-8"))?;
    let raw =
        Zeroizing::new(hex::decode(s.trim()).map_err(|_| format!("{IDENTITY_FILE}: not hex"))?);
    IdentityKeyPair::from_cose(&raw)
        .map_err(|_| format!("{IDENTITY_FILE}: not a COSE Ed25519 identity key"))
}

/// Encode an identity the way [`parse_identity`] reads it.
pub fn encode_identity(identity: &IdentityKeyPair) -> Zeroizing<String> {
    let cose = Zeroizing::new(identity.to_cose());
    Zeroizing::new(hex::encode(&*cose))
}

/// `psks.json`: `{"<name>": "<64 hex>", ...}`. Names are 1-64 of
/// `[A-Za-z0-9._-]`, starting with a letter or digit; no name or key twice.
pub fn parse_psks(bytes: &[u8]) -> Result<Vec<NamedPsk>, String> {
    let entries: Entries<String> =
        serde_json::from_slice(bytes).map_err(|e| json_error(PSKS_FILE, &e))?;
    if entries.0.is_empty() {
        return Err(format!("{PSKS_FILE}: no entries"));
    }
    let mut out: Vec<NamedPsk> = Vec::new();
    for (name, value) in entries.0 {
        let value = Zeroizing::new(value);
        if !valid_name(&name) {
            return Err(format!(
                "{PSKS_FILE}: names must be 1-64 of A-Z a-z 0-9 . _ - and start with a letter or digit"
            ));
        }
        if out.iter().any(|p| p.name == name) {
            return Err(format!("{PSKS_FILE}: name {name:?} given twice"));
        }
        let psk = Psk::from_hex(value.trim())
            .map_err(|_| format!("{PSKS_FILE}: the key for {name:?} is not 64 hex characters"))?;
        if out.iter().any(|p| p.psk == psk) {
            return Err(format!("{PSKS_FILE}: the key for {name:?} is used twice"));
        }
        out.push(NamedPsk { name, psk });
    }
    Ok(out)
}

pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37";
    // Built at test time; not a real token.
    fn fake_secret() -> String {
        format!("0.{}", crate::util::random_hex(20))
    }

    #[test]
    fn items_ok() {
        let secret = fake_secret();
        let json = format!(
            r#"{{"{ID}": {{"label": "example item (agent token)", "fields": {{"password": "{secret}"}}}}}}"#
        );
        let item = parse_items(json.as_bytes()).expect("parses");
        assert_eq!(item.id, ID);
        assert_eq!(item.label, "example item (agent token)");
        assert_eq!(item.field_names(), vec!["password"]);
        let cred = item.credential();
        assert_eq!(
            cred.password.as_deref().map(|s| s.as_str()),
            Some(secret.as_str())
        );
        assert_eq!(cred.credential_id.as_deref(), Some(ID));
        assert!(cred.username.is_none());
    }

    #[test]
    fn items_rejects_bad_shapes_without_echoing_values() {
        let secret = fake_secret();
        let cases = [
            "{}".to_string(),
            format!(
                r#"{{"{ID}": {{"label": "a", "fields": {{"password": "{secret}"}}}}, "other": {{"label": "b", "fields": {{"password": "x"}}}}}}"#
            ),
            format!(
                r#"{{"{ID}": {{"label": "a", "fields": {{"password": "{secret}"}}}}, "{ID}": {{"label": "a", "fields": {{"password": "x"}}}}}}"#
            ),
            format!(
                r#"{{"{ID}": {{"label": "a", "fields": {{"password": "{secret}"}}, "extra": 1}}}}"#
            ),
            format!(r#"{{"{ID}": {{"label": "", "fields": {{"password": "{secret}"}}}}}}"#),
            format!(r#"{{"{ID}": {{"label": "a", "fields": {{"secret": "{secret}"}}}}}}"#),
            format!(r#"{{"{ID}": {{"label": "a", "fields": {{"password": ""}}}}}}"#),
            format!(r#"{{"{ID}": {{"label": "a", "fields": {{}}}}}}"#),
            format!(r#"{{"{ID}": {{"label": "a", "fields": "{secret}"}}}}"#),
            format!(r#"{{"bad::id": {{"label": "a", "fields": {{"password": "{secret}"}}}}}}"#),
            format!(r#""{secret}""#),
            format!(
                r#"{{"{ID}": {{"label": "a", "fields": {{"password": "{secret}", "password": "x"}}}}}}"#
            ),
        ];
        for case in cases {
            let err = match parse_items(case.as_bytes()) {
                Ok(_) => panic!("accepted: {case}"),
                Err(e) => e,
            };
            assert!(!err.contains(&secret), "error echoes the value: {err}");
        }
    }

    #[test]
    fn slack_webhook_url_rules() {
        let url = "https://hooks.example.com/services/T0/B0/SECRET";
        for bytes in [format!("{url}\n"), format!("{url}\r\n"), url.to_string()] {
            assert_eq!(
                parse_slack_webhook_url(bytes.as_bytes())
                    .expect("ok")
                    .as_str(),
                url
            );
        }
        for bad in [
            String::new(),
            "\n".into(),
            format!("{url} x"),
            format!("{url}\n\n"),
            format!("{url}\x00"),
            format!("https://hooks.example.com/{}", "x".repeat(2048)),
        ] {
            let err = parse_slack_webhook_url(bad.as_bytes()).expect_err("bad");
            assert!(err.starts_with("slack_webhook_url: "), "{err}");
            assert!(!err.contains("SECRET") && !err.contains("hooks"), "{err}");
        }
    }

    #[test]
    fn notifier_files_are_read_only_when_asked_for() {
        let dir = crate::testutil::temp_dir("notifier-files");
        assert_eq!(
            load_slack_webhook_url(&dir).err().as_deref(),
            Some("slack_webhook_url: missing")
        );
        assert_eq!(
            load_ntfy_token(&dir).err().as_deref(),
            Some("ntfy_token: missing")
        );
        std::fs::write(
            dir.join(SLACK_WEBHOOK_FILE),
            "https://hooks.example.com/services/T0/B0/x\n",
        )
        .expect("write");
        assert!(load_slack_webhook_url(&dir).is_ok());
    }

    #[test]
    fn ntfy_token_rules() {
        assert_eq!(
            parse_ntfy_token(b"tk_abc\n").expect("ok").as_str(),
            "tk_abc"
        );
        assert_eq!(
            parse_ntfy_token(b"tk_abc\r\n").expect("ok").as_str(),
            "tk_abc"
        );
        assert!(parse_ntfy_token(b"").is_err());
        assert!(parse_ntfy_token(b"\n").is_err());
        assert!(parse_ntfy_token(b"tk abc").is_err());
        assert!(parse_ntfy_token(b"tk_abc\n\n").is_err());
    }

    #[test]
    fn identity_round_trip() {
        let id = IdentityKeyPair::generate();
        let hex = encode_identity(&id);
        let back = parse_identity(format!("{}\n", hex.as_str()).as_bytes()).expect("parses");
        assert_eq!(back.identity().fingerprint(), id.identity().fingerprint());
        assert!(parse_identity(b"zz").is_err());
        assert!(parse_identity(b"00").is_err());
        assert!(parse_identity(b"").is_err());
    }

    #[test]
    fn psks_ok_and_rejects() {
        let a = Psk::generate();
        let b = Psk::generate();
        let json = format!(r#"{{"mac": "{}", "alpha": "{}"}}"#, a.to_hex(), b.to_hex());
        let psks = parse_psks(json.as_bytes()).expect("parses");
        assert_eq!(psks.len(), 2);
        assert_eq!(psks[0].name, "mac");
        assert!(psks[0].psk == a);

        let ah = a.to_hex();
        let bad = [
            "{}".to_string(),
            format!(r#"{{"mac": "{ah}", "mac": "{}"}}"#, b.to_hex()),
            format!(r#"{{"mac": "{ah}", "alpha": "{ah}"}}"#),
            format!(r#"{{"mac": "{}"}}"#, &ah[..62]),
            format!(r#"{{"bad name": "{ah}"}}"#),
            format!(r#"{{"-x": "{ah}"}}"#),
            format!(r#"["{ah}"]"#),
            r#"{"mac": 5}"#.to_string(),
        ];
        for case in bad {
            let err = match parse_psks(case.as_bytes()) {
                Ok(_) => panic!("accepted: {case}"),
                Err(e) => e,
            };
            assert!(!err.contains(&ah), "error echoes a key: {err}");
            assert!(!err.contains(&ah[..62]), "error echoes a key: {err}");
        }
    }

    #[test]
    fn credential_files_may_be_sealed_and_errors_name_the_file_only() {
        use crate::sealed::SealKey;
        use crate::testutil::{seal_file, temp_dir, write_private};

        let dir = temp_dir("secrets-sealed");
        let key = SealKey::generate();
        let secret = fake_secret();
        let ntfy = format!("tk_{}", crate::util::random_hex(8));
        let identity = IdentityKeyPair::generate();
        let psk = Psk::generate();
        let items = format!(
            r#"{{"{ID}": {{"label": "example item", "fields": {{"password": "{secret}"}}}}}}"#
        );
        let psks = format!(r#"{{"mac": "{}"}}"#, psk.to_hex());
        seal_file(&dir, &key, ITEMS_FILE, items.as_bytes());
        seal_file(&dir, &key, NTFY_TOKEN_FILE, format!("{ntfy}\n").as_bytes());
        let webhook = format!("https://hooks.example.com/{}", crate::util::random_hex(16));
        seal_file(&dir, &key, SLACK_WEBHOOK_FILE, webhook.as_bytes());
        seal_file(
            &dir,
            &key,
            IDENTITY_FILE,
            encode_identity(&identity).as_bytes(),
        );
        // One stays plain: sealing is per file.
        write_private(&dir.join(PSKS_FILE), psks.as_bytes());

        let loaded = load(&dir).expect("loads");
        assert_eq!(
            loaded
                .item
                .credential()
                .password
                .as_deref()
                .map(|s| s.as_str()),
            Some(secret.as_str())
        );
        assert_eq!(load_ntfy_token(&dir).expect("ntfy").as_str(), ntfy);
        assert_eq!(
            load_slack_webhook_url(&dir).expect("webhook").as_str(),
            webhook
        );
        assert_eq!(
            loaded.identity.identity().fingerprint(),
            identity.identity().fingerprint()
        );
        assert!(loaded.psks[0].psk == psk);

        // Sealed text in a plain file is refused rather than parsed.
        let text = crate::sealed::seal(&key.public(), PSKS_FILE, psks.as_bytes()).expect("seal");
        write_private(&dir.join(PSKS_FILE), text.as_bytes());
        let err = load(&dir).err().expect("sealed text in a plain file");
        assert!(err.contains("psks.json.sealed"), "{err}");
        write_private(&dir.join(PSKS_FILE), psks.as_bytes());

        // Sealed for one name, renamed to another.
        std::fs::rename(dir.join("items.json.sealed"), dir.join("ntfy_token.sealed"))
            .expect("rename");
        seal_file(&dir, &key, ITEMS_FILE, items.as_bytes());
        let renamed = load_ntfy_token(&dir).expect_err("renamed");
        assert!(
            renamed.starts_with("ntfy_token.sealed: does not open"),
            "{renamed}"
        );

        // A rotated key with the old files left in place.
        let other = SealKey::generate();
        write_private(
            &dir.join(crate::sealed::KEY_FILE),
            other.encode().as_bytes(),
        );
        let rotated = load(&dir).err().expect("other key");
        assert!(
            rotated.starts_with("items.json.sealed: sealed for key"),
            "{rotated}"
        );

        let encoded = key.encode();
        let (_, key_hex) = encoded.rsplit_once(':').expect("key text");
        let key_hex = key_hex.to_owned();
        let webhook_err = load_slack_webhook_url(&dir).expect_err("other key");
        for err in [err, renamed, rotated, webhook_err] {
            for value in [&secret, &ntfy, &webhook, &psk.to_hex(), &key_hex] {
                assert!(
                    !err.contains(value.as_str()),
                    "an error holds a value: {err}"
                );
            }
        }
    }

    #[test]
    fn load_reports_missing_files_by_name() {
        let dir = crate::testutil::temp_dir("secrets-missing");
        let err = match load(&dir) {
            Ok(_) => panic!("loaded from an empty directory"),
            Err(e) => e,
        };
        assert!(err.starts_with("items.json"), "{err}");
    }
}
