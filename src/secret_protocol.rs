//! The body of a secret request carried inside an Agent Access credential query.
//!
//! The identity credential itself is the PSK: it authenticates the relay
//! session and is not copied into this payload. Three requests share the
//! channel:
//!
//! - A release (`boopie run --secret` or `--bundle`) carries the SHA-256 of
//!   that credential, the secrets and the variables they are set as (or one
//!   bundle name), the command digest, and a nonce. The reply is the values,
//!   keyed by variable.
//! - A listing (`boopie secrets`) carries only the credential hash. The reply
//!   is the names and permissions this identity may ask for, and no value.
//! - A read (`boopie secret read`) asks for one value for stdout. Its own
//!   prefix and reply ID keep it separate even on older peers.

use std::ffi::OsStr;

use ap_client::{CredentialData, CredentialQuery};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::identities::valid_env_name;
use crate::permission::Permission;
use crate::secret_store::acceptable;

pub const PREFIX: &str = "boopie-secret:v1:";
/// A listing request. It names no secret and no command.
pub const LIST_PREFIX: &str = "boopie-secret-list:v1:";
const READ_PREFIX: &str = "boopie-secret-read:v1:";
pub const READ_CREDENTIAL_ID: &str = "boopie-secret-read";
pub const MAX_NAMES: usize = 16;
/// Bundles one identity may have.
pub const MAX_BUNDLES: usize = 16;
/// Grants one identity may have. A listing longer than this is refused.
pub const MAX_GRANTS: usize = 64;
/// Shown on the approval page. The digest still binds the real command.
pub const MAX_COMMAND_LINE: usize = 200;

const RELEASE_ID: &str = "boopie-secret";
/// Identifies a listing in both the reply and the SDK's send audit event.
pub const LIST_CREDENTIAL_ID: &str = "boopie-secret-list";

/// One secret and the environment variable it is set as on the command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub env: String,
    pub secret: String,
}

impl Mapping {
    /// The variable has the secret's own name.
    pub fn same(name: &str) -> Self {
        Self {
            env: name.to_owned(),
            secret: name.to_owned(),
        }
    }
}

/// What one release asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Release {
    /// These secrets, set as these variables.
    Secrets(Vec<Mapping>),
    /// A bundle named in this identity's grants. Central boopie resolves its
    /// members, so the client does not name them.
    Bundle(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretQuery {
    pub release: Release,
    pub cmd: String,
    pub nonce: String,
    pub id_hash: String,
    /// Length-capped command line for the approver. Not a substitute for `cmd`.
    pub line: String,
    /// Full display length in characters, if reported by the client.
    pub line_len: Option<usize>,
}

/// Ask for this identity's grants: names and permissions, never values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListQuery {
    pub id_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadQuery {
    pub name: String,
    pub nonce: String,
    pub id_hash: String,
}

impl ReadQuery {
    fn valid(&self) -> bool {
        valid_env_name(&self.name) && is_hex(&self.nonce, 32) && is_hex(&self.id_hash, 64)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadReply {
    name: String,
    nonce: String,
    value: Zeroizing<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Release(SecretQuery),
    Read(ReadQuery),
    List(ListQuery),
}

/// The routing prefix stays the same. Older brokers check the body version
/// but ignore unknown fields, so mappings and bundles must not use v1.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    v: u32,
    names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle: Option<String>,
    cmd: String,
    nonce: String,
    id_hash: String,
    #[serde(default)]
    line: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    line_len: Option<usize>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListWire {
    v: u32,
    id_hash: String,
}

/// What `boopie secrets` prints: the secrets and bundles this identity may
/// ask for. A `never` grant, and a bundle that is `never`, are left out
/// because they cannot be requested.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listing {
    pub secrets: Vec<ListedSecret>,
    pub bundles: Vec<ListedBundle>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListedSecret {
    pub name: String,
    pub permission: Permission,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListedBundle {
    pub name: String,
    /// The strictest of its members' permissions and its own.
    pub permission: Permission,
    pub secrets: Vec<Mapping>,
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

/// Mask while argument boundaries are still known. Only the digest binds argv.
pub fn command_line(args: &[impl AsRef<OsStr>]) -> (String, usize) {
    summarize(args.iter().map(|s| s.as_ref().to_str().unwrap_or_default()))
}

// Even a program name or a flag can be a credential. Use a fixed vocabulary,
// not a blacklist of sensitive option spellings. At the first ambiguous word
// stop altogether: the rest may be a value, a header, or a shell script.
fn summarize<'a>(mut words: impl Iterator<Item = &'a str>) -> (String, usize) {
    const HIDDEN: &str = "[redacted]";
    const PROGRAMS: &[&str] = &[
        "sh", "bash", "zsh", "fish", "dash", "env", "curl", "wget", "npx", "node", "python",
        "python3", "pip", "uv", "ruby", "ansible",
    ];
    const WITH_SUBCOMMAND: &[&str] = &[
        "make",
        "git",
        "gh",
        "npm",
        "pnpm",
        "yarn",
        "go",
        "cargo",
        "docker",
        "kubectl",
        "terraform",
        "boopie",
    ];
    const SUBCOMMANDS: &[&str] = &[
        "run", "test", "build", "publish", "deploy", "install", "push", "pull", "fetch", "get",
        "apply", "plan", "delete", "create", "status", "exec",
    ];
    const SWITCHES: &[&str] = &[
        "--dry-run",
        "--verbose",
        "--quiet",
        "--release",
        "--locked",
        "--force",
        "--help",
        "--version",
        "--silent",
        "--fail",
        "--json",
    ];
    let executable = words.next().unwrap_or_default();
    let program = executable
        .strip_prefix("/usr/local/bin/")
        .or_else(|| executable.strip_prefix("/usr/bin/"))
        .or_else(|| executable.strip_prefix("/bin/"))
        .unwrap_or(executable);
    if !PROGRAMS.contains(&program) && !WITH_SUBCOMMAND.contains(&program) {
        return (HIDDEN.into(), HIDDEN.len());
    }
    // Keep an explicitly supplied, allowlisted path distinct from a PATH lookup.
    let mut line = executable.to_string();
    for (index, word) in words.enumerate() {
        line.push(' ');
        let subcommand =
            index == 0 && WITH_SUBCOMMAND.contains(&program) && SUBCOMMANDS.contains(&word);
        if subcommand || SWITCHES.contains(&word) {
            line.push_str(word);
        } else {
            if word == "-c"
                && matches!(
                    program,
                    "sh" | "bash" | "zsh" | "dash" | "fish" | "python" | "python3"
                )
            {
                line.push_str("-c ");
            }
            line.push_str(HIDDEN);
            break;
        }
    }
    let len = line.len();
    line.truncate(MAX_COMMAND_LINE); // ASCII by construction
    (line, len)
}

/// Older or untrusted clients can submit arbitrary text. Never reconstruct
/// quoting. Preserve a truncation warning even when masking shortens the line.
pub(crate) fn reported_command(line: &str, total: Option<usize>) -> (String, Option<usize>) {
    const CUT: &str = " [truncated]";
    const UNKNOWN: &str = " [possibly truncated]";
    // The old length may refer to unmasked text. Carry just a warning, not
    // a potentially misleading character count, across the wire and storage.
    let warning = if total.is_some_and(|n| n > MAX_COMMAND_LINE) || line.ends_with(CUT) {
        CUT
    } else if (line.chars().count() >= MAX_COMMAND_LINE && total.is_none())
        || line.ends_with(UNKNOWN)
    {
        UNKNOWN
    } else {
        ""
    };
    let words = line.strip_suffix(warning).unwrap_or(line);
    let (mut safe, len) = summarize(words.split(' '));
    let warning = if len > MAX_COMMAND_LINE { CUT } else { warning };
    if safe.len() + warning.len() > MAX_COMMAND_LINE {
        // Never split a switch or the redaction marker.
        let prefix = &safe[..MAX_COMMAND_LINE - warning.len()];
        safe.truncate(prefix.rfind(' ').unwrap_or(0));
    }
    safe.push_str(warning);
    let count = (safe.len() == MAX_COMMAND_LINE).then_some(MAX_COMMAND_LINE);
    (safe, count)
}

pub fn is_secret_query(query: &CredentialQuery) -> bool {
    matches!(query, CredentialQuery::Id(id) if id.starts_with(PREFIX))
        || is_list_query(query)
        || is_read_query(query)
}

pub fn is_read_query(query: &CredentialQuery) -> bool {
    matches!(query, CredentialQuery::Id(id) if id.starts_with(READ_PREFIX))
}

/// A `boopie secrets` listing, which releases nothing.
pub fn is_list_query(query: &CredentialQuery) -> bool {
    matches!(query, CredentialQuery::Id(id) if id.starts_with(LIST_PREFIX))
}

fn release_version(env: &[String], bundle: Option<&str>) -> u32 {
    if env.is_empty() && bundle.is_none() {
        1
    } else {
        2
    }
}

pub fn encode(query: &SecretQuery) -> Result<String, &'static str> {
    validate(query)?;
    let (names, env, bundle) = match &query.release {
        Release::Bundle(name) => (Vec::new(), Vec::new(), Some(name.clone())),
        Release::Secrets(list) => {
            let names = list.iter().map(|m| m.secret.clone()).collect();
            let env = if list.iter().all(|m| m.env == m.secret) {
                Vec::new()
            } else {
                list.iter().map(|m| m.env.clone()).collect()
            };
            (names, env, None)
        }
    };
    let (line, line_len) = reported_command(&query.line, query.line_len);
    let wire = Wire {
        v: release_version(&env, bundle.as_deref()),
        names,
        env,
        bundle,
        cmd: query.cmd.clone(),
        nonce: query.nonce.clone(),
        id_hash: query.id_hash.clone(),
        line,
        line_len,
    };
    let bytes = serde_json::to_vec(&wire).map_err(|_| "encode")?;
    if bytes.len() > 2048 {
        return Err("encode");
    }
    Ok(format!("{PREFIX}{}", hex::encode(bytes)))
}

pub fn encode_read(query: &ReadQuery) -> Result<String, &'static str> {
    if !query.valid() {
        return Err("malformed secret read");
    }
    let bytes = serde_json::to_vec(query).map_err(|_| "encode")?;
    Ok(format!("{READ_PREFIX}{}", hex::encode(bytes)))
}

pub fn encode_list(query: &ListQuery) -> Result<String, &'static str> {
    if !is_hex(&query.id_hash, 64) {
        return Err("encode");
    }
    let wire = ListWire {
        v: 1,
        id_hash: query.id_hash.clone(),
    };
    let bytes = serde_json::to_vec(&wire).map_err(|_| "encode")?;
    Ok(format!("{LIST_PREFIX}{}", hex::encode(bytes)))
}

fn body(raw: &str, prefix: &str) -> Result<Vec<u8>, &'static str> {
    let Some(hex_body) = raw.strip_prefix(prefix) else {
        return Err("not a secret request");
    };
    if hex_body.len() > 4096 || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("malformed secret request");
    }
    hex::decode(hex_body).map_err(|_| "malformed secret request")
}

pub fn decode(raw: &str) -> Result<SecretQuery, &'static str> {
    let bytes = body(raw, PREFIX)?;
    let wire: Wire = serde_json::from_slice(&bytes).map_err(|_| "malformed secret request")?;
    if wire.v != release_version(&wire.env, wire.bundle.as_deref()) {
        return Err("malformed secret request");
    }
    let release = match wire.bundle {
        Some(name) => {
            if !wire.names.is_empty() || !wire.env.is_empty() {
                return Err("malformed secret request");
            }
            Release::Bundle(name)
        }
        None if wire.env.is_empty() => {
            Release::Secrets(wire.names.iter().map(|n| Mapping::same(n)).collect())
        }
        None => {
            if wire.env.len() != wire.names.len() {
                return Err("malformed secret request");
            }
            Release::Secrets(
                wire.env
                    .into_iter()
                    .zip(wire.names)
                    .map(|(env, secret)| Mapping { env, secret })
                    .collect(),
            )
        }
    };
    let mut query = SecretQuery {
        release,
        cmd: wire.cmd,
        nonce: wire.nonce,
        id_hash: wire.id_hash,
        line: wire.line,
        line_len: wire.line_len,
    };
    validate(&query)?;
    // The sender need not be our CLI. Check the original wire length and
    // controls first, then discard untrusted text before passing it on.
    (query.line, query.line_len) = reported_command(&query.line, query.line_len);
    Ok(query)
}

fn decode_list(raw: &str) -> Result<ListQuery, &'static str> {
    let bytes = body(raw, LIST_PREFIX)?;
    let wire: ListWire = serde_json::from_slice(&bytes).map_err(|_| "malformed secret request")?;
    if wire.v != 1 || !is_hex(&wire.id_hash, 64) {
        return Err("malformed secret request");
    }
    Ok(ListQuery {
        id_hash: wire.id_hash,
    })
}

pub fn decode_request(query: &CredentialQuery) -> Result<Request, &'static str> {
    match query {
        CredentialQuery::Id(id) if id.starts_with(READ_PREFIX) => {
            let bytes = body(id, READ_PREFIX)?;
            let read: ReadQuery =
                serde_json::from_slice(&bytes).map_err(|_| "malformed secret read")?;
            if !bytes.starts_with(b"{") || !read.valid() {
                return Err("malformed secret read");
            }
            Ok(Request::Read(read))
        }
        CredentialQuery::Id(id) if id.starts_with(LIST_PREFIX) => {
            decode_list(id).map(Request::List)
        }
        CredentialQuery::Id(id) => decode(id).map(Request::Release),
        _ => Err("not a secret request"),
    }
}

/// Never let a released value redirect the proxy, replace the session or
/// change how the approved program is found. Only targets are reserved.
fn check_target(env: &str) -> Result<(), &'static str> {
    if matches!(
        env,
        "HTTP_PROXY"
            | "http_proxy"
            | "BOOPIE_SESSION"
            | "PATH"
            | "HTTPS_PROXY"
            | "https_proxy"
            | "NO_PROXY"
            | "no_proxy"
            | "SSL_CERT_FILE"
            | "REQUESTS_CA_BUNDLE"
            | "NODE_EXTRA_CA_CERTS"
            | "CURL_CA_BUNDLE"
            | "BOOPIE_PROXY_CA_FILE"
    ) {
        return Err("proxy, CA, BOOPIE_SESSION and PATH variables are reserved targets");
    }
    if !valid_env_name(env) {
        return Err("the target must be an environment variable name");
    }
    Ok(())
}

/// Variables are environment variable names and are distinct. Secret names
/// are environment variable names too, and one secret may be set as two
/// variables.
pub fn check_mapping(list: &[Mapping]) -> Result<(), &'static str> {
    if list.is_empty() || list.len() > MAX_NAMES {
        return Err("malformed secret request");
    }
    for (i, mapping) in list.iter().enumerate() {
        check_target(&mapping.env)?;
        if !valid_env_name(&mapping.secret) {
            return Err("the secret must be an environment variable name");
        }
        if list[..i].iter().any(|m| m.env == mapping.env) {
            return Err("cannot set the same variable twice");
        }
    }
    Ok(())
}

fn validate(query: &SecretQuery) -> Result<(), &'static str> {
    match &query.release {
        Release::Secrets(list) => check_mapping(list)?,
        Release::Bundle(name) => {
            if !crate::secrets::valid_name(name) {
                return Err("malformed secret request");
            }
        }
    }
    if !is_hex(&query.cmd, 64) || !is_hex(&query.nonce, 32) || !is_hex(&query.id_hash, 64) {
        return Err("malformed secret request");
    }
    let line_len = query.line.chars().count();
    if line_len == 0
        || line_len > MAX_COMMAND_LINE
        || query
            .line_len
            .is_some_and(|n| n.min(MAX_COMMAND_LINE) != line_len)
        || query.line.chars().any(crate::util::is_display_control)
    {
        return Err("malformed secret request");
    }
    Ok(())
}

pub(crate) fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The only bytes sent back are the requested values, keyed by the variable
/// each is set as, as a JSON object in `password`. Every other field stays
/// empty so the secret-store token has nowhere to ride.
pub fn credential_from_values(
    values: &[(String, Zeroizing<String>)],
) -> Result<CredentialData, &'static str> {
    let mut map = serde_json::Map::new();
    for (name, value) in values {
        check_target(name)?;
        if !acceptable(value) || map.contains_key(name) {
            return Err("bad secret value");
        }
        map.insert(
            name.clone(),
            serde_json::Value::String(value.as_str().to_owned()),
        );
    }
    let json = serde_json::to_string(&map).map_err(|_| "bad secret value")?;
    Ok(only_password(json, RELEASE_ID))
}

fn only_password(json: String, id: &str) -> CredentialData {
    CredentialData {
        username: None,
        password: Some(Zeroizing::new(json)),
        totp: None,
        uri: None,
        notes: None,
        credential_id: Some(id.into()),
        domain: None,
    }
}

fn only_password_of<'a>(data: &'a CredentialData, id: &str) -> Result<&'a str, &'static str> {
    if data.username.is_some()
        || data.totp.is_some()
        || data.uri.is_some()
        || data.notes.is_some()
        || data.domain.is_some()
        || data.credential_id.as_deref() != Some(id)
    {
        return Err("unexpected credential fields");
    }
    data.password
        .as_ref()
        .map(|p| p.as_str())
        .ok_or("missing secret values")
}

/// Accept a reply only when it is exactly the expected variables and
/// nothing else. For a bundle the client does not know the variables, so
/// `expected` is `None`: any 1 to [`MAX_NAMES`] valid variable names.
pub fn values_from_credential(
    data: &CredentialData,
    expected: Option<&[String]>,
) -> Result<Vec<(String, Zeroizing<String>)>, &'static str> {
    let password = only_password_of(data, RELEASE_ID)?;
    let parsed: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(password).map_err(|_| "bad secret values")?;
    let names: Vec<String> = match expected {
        Some(names) => {
            if parsed.len() != names.len()
                || parsed
                    .keys()
                    .any(|key| !names.iter().any(|name| name == key))
            {
                return Err("secret names do not match");
            }
            names.to_vec()
        }
        None => {
            if parsed.is_empty() || parsed.len() > MAX_NAMES {
                return Err("secret names do not match");
            }
            parsed.keys().cloned().collect()
        }
    };
    let mut out = Vec::new();
    for name in names {
        check_target(&name)?;
        match parsed.get(&name) {
            Some(serde_json::Value::String(value)) if acceptable(value) => {
                out.push((name, Zeroizing::new(value.clone())));
            }
            _ => return Err("secret names do not match"),
        }
    }
    Ok(out)
}

pub(crate) fn credential_from_read(
    name: String,
    nonce: String,
    value: Zeroizing<String>,
) -> Result<CredentialData, &'static str> {
    if !acceptable(&value) {
        return Err("bad secret value");
    }
    let json =
        serde_json::to_string(&ReadReply { name, nonce, value }).map_err(|_| "bad secret value")?;
    Ok(only_password(json, READ_CREDENTIAL_ID))
}

/// Validate the entire envelope before exposing any part of the value.
pub fn read_from_credential(
    data: &CredentialData,
    query: &ReadQuery,
) -> Result<Zeroizing<String>, &'static str> {
    let json = only_password_of(data, READ_CREDENTIAL_ID)?;
    let reply: ReadReply = serde_json::from_str(json).map_err(|_| "bad read reply")?;
    if !json.starts_with('{')
        || reply.name != query.name
        || reply.nonce != query.nonce
        || !acceptable(&reply.value)
    {
        return Err("bad read reply");
    }
    Ok(reply.value)
}

pub fn credential_from_listing(listing: &Listing) -> Result<CredentialData, &'static str> {
    check_listing(listing)?;
    let json = serde_json::to_string(listing).map_err(|_| "bad listing")?;
    Ok(only_password(json, LIST_CREDENTIAL_ID))
}

/// A listing reply: names and permissions only. A value field, a `never`
/// entry, or a name that is not allowed refuses the whole reply.
pub fn listing_from_credential(data: &CredentialData) -> Result<Listing, &'static str> {
    let password = only_password_of(data, LIST_CREDENTIAL_ID)?;
    let listing: Listing = serde_json::from_str(password).map_err(|_| "bad listing")?;
    check_listing(&listing)?;
    Ok(listing)
}

fn check_listing(listing: &Listing) -> Result<(), &'static str> {
    if listing.secrets.len() > MAX_GRANTS || listing.bundles.len() > MAX_BUNDLES {
        return Err("bad listing");
    }
    for (i, secret) in listing.secrets.iter().enumerate() {
        if !valid_env_name(&secret.name)
            || secret.permission == Permission::Never
            || listing.secrets[..i].iter().any(|s| s.name == secret.name)
        {
            return Err("bad listing");
        }
    }
    for (i, bundle) in listing.bundles.iter().enumerate() {
        if !crate::secrets::valid_name(&bundle.name)
            || bundle.permission == Permission::Never
            || listing.bundles[..i].iter().any(|b| b.name == bundle.name)
            || check_mapping(&bundle.secrets).is_err()
        {
            return Err("bad listing");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(list: Release) -> SecretQuery {
        SecretQuery {
            release: list,
            cmd: "ab".repeat(32),
            nonce: "cd".repeat(16),
            id_hash: "ef".repeat(32),
            line: "cargo --verbose".into(),
            line_len: None,
        }
    }

    fn wire_of(encoded: &str) -> serde_json::Value {
        let body = encoded.strip_prefix(PREFIX).expect("prefix");
        serde_json::from_slice(&hex::decode(body).expect("hex")).expect("json")
    }

    #[test]
    fn a_bad_payload_is_refused_and_extra_fields_cannot_carry_a_token() {
        assert!(decode("boopie-secret:v1:zzzz").is_err());
        assert!(decode("boopie-secret:v1:").is_err());
        assert!(!is_secret_query(&CredentialQuery::Id("other".into())));
        let query = release(Release::Secrets(vec![Mapping::same("FOO")]));
        let encoded = encode(&query).expect("encode");
        assert!(is_secret_query(&CredentialQuery::Id(encoded.clone())));
        assert_eq!(decode(&encoded).expect("decode"), query);
        // A plain request is the same bytes an older client sends.
        assert!(wire_of(&encoded).get("env").is_none());
        assert!(wire_of(&encoded).get("bundle").is_none());

        let mut data = credential_from_values(&[("FOO".into(), Zeroizing::new("s3cret".into()))])
            .expect("credential");
        let foo = ["FOO".to_string()];
        assert!(values_from_credential(&data, Some(&foo)).is_ok());
        data.notes = Some("canary-token".into());
        assert!(values_from_credential(&data, Some(&foo)).is_err());
        let text = data.password.expect("password");
        assert!(!text.contains("canary-token"));
    }

    #[test]
    fn only_plain_releases_pass_the_legacy_version_check() {
        // An older broker ignores unknown fields, including `env`. Its
        // version check must reject the request before it uses `names`.
        #[derive(Deserialize)]
        struct Legacy {
            v: u32,
            names: Vec<String>,
        }
        fn legacy_names(raw: &str) -> Option<Vec<String>> {
            let wire: Legacy = serde_json::from_slice(&body(raw, PREFIX).ok()?).ok()?;
            (wire.v == 1).then_some(wire.names)
        }
        let plain = Release::Secrets(vec![Mapping::same("KEY")]);
        let mapped = Release::Secrets(vec![Mapping {
            env: "TOKEN".into(),
            secret: "KEY".into(),
        }]);
        for (request, version) in [
            (plain, 1),
            (mapped, 2),
            (Release::Bundle("deploy".into()), 2),
        ] {
            let query = release(request);
            let raw = encode(&query).expect("encode");
            let mut wire = wire_of(&raw);
            assert_eq!(wire["v"], version);
            assert_eq!(legacy_names(&raw).is_some(), version == 1);
            assert_eq!(decode(&raw).expect("round trip"), query);
            for bad in [3 - version, 3] {
                wire["v"] = bad.into();
                let forged = format!("{PREFIX}{}", hex::encode(wire.to_string()));
                assert!(decode(&forged).is_err());
            }
        }
    }

    #[test]
    fn reserved_targets_are_refused_even_for_forged_requests_and_bundle_replies() {
        let query = release(Release::Secrets(vec![Mapping::same("TOKEN")]));
        let plain = wire_of(&encode(&query).expect("encode"));
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "BOOPIE_SESSION",
            "PATH",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "CURL_CA_BUNDLE",
            "BOOPIE_PROXY_CA_FILE",
        ] {
            let mut wire = plain.clone();
            wire["v"] = 2.into();
            wire["env"] = serde_json::json!([key]);
            let raw = format!("{PREFIX}{}", hex::encode(wire.to_string()));
            assert!(decode(&raw).is_err_and(|e| e.contains("reserved")));
            let reply = only_password(serde_json::json!({(key): "value"}).to_string(), RELEASE_ID);
            assert!(values_from_credential(&reply, None).is_err());
        }
    }

    #[test]
    fn a_mapping_names_the_variable_and_round_trips() {
        let mapped = vec![
            Mapping {
                env: "GH_TOKEN".into(),
                secret: "GITHUB_TOKEN".into(),
            },
            Mapping {
                env: "GITHUB_TOKEN".into(),
                secret: "GITHUB_TOKEN".into(),
            },
        ];
        let query = release(Release::Secrets(mapped));
        let encoded = encode(&query).expect("encode");
        let wire = wire_of(&encoded);
        assert_eq!(
            wire["names"],
            serde_json::json!(["GITHUB_TOKEN", "GITHUB_TOKEN"])
        );
        assert_eq!(wire["env"], serde_json::json!(["GH_TOKEN", "GITHUB_TOKEN"]));
        assert_eq!(decode(&encoded).expect("decode"), query);

        // Two secrets cannot be set as one variable.
        let clash = release(Release::Secrets(vec![
            Mapping {
                env: "TOKEN".into(),
                secret: "A".into(),
            },
            Mapping {
                env: "TOKEN".into(),
                secret: "B".into(),
            },
        ]));
        assert!(encode(&clash).is_err());
        let bad_env = release(Release::Secrets(vec![Mapping {
            env: "1X".into(),
            secret: "A".into(),
        }]));
        assert!(encode(&bad_env).is_err());
    }

    #[test]
    fn a_bundle_request_names_no_secret_and_an_older_broker_refuses_it() {
        let query = release(Release::Bundle("deploy".into()));
        let encoded = encode(&query).expect("encode");
        let wire = wire_of(&encoded);
        assert_eq!(wire["names"], serde_json::json!([]));
        assert_eq!(wire["bundle"], "deploy");
        assert_eq!(decode(&encoded).expect("decode"), query);
        assert!(encode(&release(Release::Bundle("no spaces".into()))).is_err());

        // A bundle that also names secrets is not a request this side makes.
        let mut forged = wire;
        forged["names"] = serde_json::json!(["FOO"]);
        let raw = format!(
            "{PREFIX}{}",
            hex::encode(serde_json::to_vec(&forged).expect("json"))
        );
        assert!(decode(&raw).is_err());

        // A bundle reply has variables the client did not name.
        let data = credential_from_values(&[
            ("A".into(), Zeroizing::new("one".into())),
            ("B".into(), Zeroizing::new("two".into())),
        ])
        .expect("credential");
        let got = values_from_credential(&data, None).expect("bundle values");
        assert_eq!(got.len(), 2);
        assert!(values_from_credential(&data, Some(&["A".to_string()])).is_err());
    }

    #[test]
    fn reads_never_mix_with_commands_listings_or_other_reads() {
        let read = ReadQuery {
            name: "KEY".into(),
            nonce: "ab".repeat(16),
            id_hash: "cd".repeat(32),
        };
        let encoded = encode_read(&read).expect("read");
        assert!(decode(&encoded).is_err());
        let request = CredentialQuery::Id(encoded.clone());
        assert!(is_secret_query(&request) && !is_list_query(&request));
        assert_eq!(decode_request(&request), Ok(Request::Read(read.clone())));
        assert!(decode_request(&CredentialQuery::Id(encoded.replace(":v1:", ":v2:"))).is_err());
        for (key, bad) in [
            ("name", "A=B"),
            ("nonce", "1"),
            ("id_hash", "bad"),
            ("bundle", "X"),
            ("cmd", "x"),
            ("names", "X"),
            ("env", "X"),
        ] {
            let mut wire = serde_json::to_value(&read).expect("json");
            wire[key] = bad.into();
            let raw = format!("{READ_PREFIX}{}", hex::encode(wire.to_string()));
            assert!(decode_request(&CredentialQuery::Id(raw)).is_err());
        }
        let marker = "value-canary\n\"";
        let mut data = credential_from_read(
            read.name.clone(),
            read.nonce.clone(),
            Zeroizing::new(marker.into()),
        )
        .expect("reply");
        assert_eq!(
            read_from_credential(&data, &read).expect("value").as_str(),
            marker
        );
        assert!(listing_from_credential(&data).is_err());
        assert!(values_from_credential(&data, None).is_err());
        for id in [LIST_CREDENTIAL_ID, RELEASE_ID] {
            data.credential_id = Some(id.into());
            assert!(read_from_credential(&data, &read).is_err());
        }
        data.credential_id = Some(READ_CREDENTIAL_ID.into());
        data.notes = Some("token-canary".into());
        assert!(read_from_credential(&data, &read).is_err());
        data.notes = None;
        let json = data.password.expect("password");
        for bad in [
            json.replace("KEY", "OTHER"),
            json.replace(&read.nonce, "wrong"),
            json.replace('{', r#"{"extra":"token-canary","#),
            json.replace('{', r#"{"value":"token-canary","#),
            json.replace("value-canary", r#"\u0000"#),
        ] {
            let bad = only_password(bad, READ_CREDENTIAL_ID);
            assert!(matches!(
                read_from_credential(&bad, &read),
                Err("bad read reply")
            ));
        }
    }

    #[test]
    fn a_listing_carries_names_and_permissions_and_no_value() {
        let list = ListQuery {
            id_hash: "ef".repeat(32),
        };
        let encoded = encode_list(&list).expect("encode");
        let query = CredentialQuery::Id(encoded);
        assert!(is_secret_query(&query));
        assert_eq!(decode_request(&query).expect("decode"), Request::List(list));

        let listing = Listing {
            secrets: vec![ListedSecret {
                name: "NPM_TOKEN".into(),
                permission: Permission::Always,
            }],
            bundles: vec![ListedBundle {
                name: "deploy".into(),
                permission: Permission::Approval,
                secrets: vec![Mapping {
                    env: "NPM_CONFIG_TOKEN".into(),
                    secret: "NPM_TOKEN".into(),
                }],
            }],
        };
        let data = credential_from_listing(&listing).expect("credential");
        assert_eq!(listing_from_credential(&data).expect("listing"), listing);
        // A listing is not a release, and a release is not a listing.
        assert!(values_from_credential(&data, None).is_err());
        let values = credential_from_values(&[("NPM_TOKEN".into(), Zeroizing::new("v".into()))])
            .expect("values");
        assert!(listing_from_credential(&values).is_err());

        // A field that could carry a value is refused.
        let extra = only_password(
            r#"{"secrets":[{"name":"A","permission":"always","value":"leak"}],"bundles":[]}"#
                .into(),
            LIST_CREDENTIAL_ID,
        );
        assert!(listing_from_credential(&extra).is_err());
        let never = Listing {
            secrets: vec![ListedSecret {
                name: "A".into(),
                permission: Permission::Never,
            }],
            bundles: Vec::new(),
        };
        assert!(credential_from_listing(&never).is_err());
    }

    #[test]
    fn command_previews_hide_display_controls_and_reject_raw_ones() {
        for ch in ['\u{202e}', '\u{2066}', '\u{200b}', '\u{ad}', '\u{feff}'] {
            let mut query = release(Release::Secrets(vec![Mapping::same("FOO")]));
            query.line = format!("a{ch}b");
            assert!(encode(&query).is_err());
            let (line, len) = command_line(&[&query.line]);
            assert_eq!(line, "[redacted]");
            assert_eq!(line.chars().count(), len);
            query.line = line;
            query.line_len = Some(len);
            assert!(encode(&query).is_ok());
        }
    }

    #[test]
    fn masked_commands_preserve_safe_paths_and_distinguish_known_make_targets() {
        for (argv, expected) in [
            (["make", "test"], "make test"),
            (["make", "deploy"], "make deploy"),
            (["make", "private-target"], "make [redacted]"),
            (["/usr/local/bin/git", "push"], "/usr/local/bin/git push"),
            (["git", "push"], "git push"),
            (["/private/bin/git", "push"], "[redacted]"),
        ] {
            let (line, total) = command_line(&argv);
            assert_eq!(line, expected);
            assert_eq!(reported_command(&line, Some(total)).0, expected);
        }
    }

    #[test]
    fn the_wire_preview_omits_untrusted_values_before_truncation() {
        for arg in [
            "--token=canary",
            "AUTH=canary",
            "Authorization: Bearer canary",
            "canary",
            "https://user:canary@",
            "-pcanary",
            "--verbose canary",
            "<script>canary",
            "\u{202e}canary",
        ] {
            let args = ["/usr/bin/curl", "--silent", arg, "--verbose"];
            let (preview, _) = command_line(&args);
            assert_eq!(preview, "/usr/bin/curl --silent [redacted]");
            let mut request = release(Release::Bundle("deploy".into()));
            request.cmd = command_digest(&args).expect("digest");
            request.line = preview;
            let wire = wire_of(&encode(&request).expect("encode"));
            assert!(!wire.to_string().contains("canary"));
            assert_eq!(wire["cmd"], request.cmd);
        }
        let mut args = vec!["cargo", "publish"];
        args.extend(["--verbose"; 19]);
        args.push("canary-crosses-boundary");
        let (line, total) = command_line(&args);
        assert!(!line.contains("canary"));
        let safe = reported_command(&line, Some(total));
        assert!(safe.0.ends_with("[truncated]") && safe.0.len() <= MAX_COMMAND_LINE);
        assert_eq!(reported_command(&safe.0, safe.1), safe);
    }

    #[test]
    fn command_digest_changes_with_the_argument() {
        let a = command_digest(&["tool", "one"]).expect("a");
        let b = command_digest(&["tool", "two"]).expect("b");
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        assert_eq!(command_line(&["cargo", "test"]), ("cargo test".into(), 10));
        assert_eq!(command_line(&["a\nb"]).0, "[redacted]");
        let mut argv = vec!["cargo"];
        argv.extend(["--verbose"; 24]);
        let (line, len) = command_line(&argv);
        assert_eq!(line.len(), MAX_COMMAND_LINE);
        assert_eq!(len, 245);
        let mut query = release(Release::Secrets(vec![Mapping::same("FOO")]));
        query.line_len = Some(len);
        assert!(encode(&query).is_err(), "inconsistent preview length");
    }
}
