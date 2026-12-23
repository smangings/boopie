//! Trust-model configuration: vaults, services, tools, and rules.
//!
//! A vault is a box of services. A service has one host and either a
//! credential or a canary. Permissions are `always`, `approval`, or `never`.
//! Rules are the overlay: block, approval, allow, and a rate limit. They sit
//! at three scopes: the top of the file (every vault), a vault (every service
//! in it), and a service. Only a service rule may allow, so a rule above a
//! service can only make it stricter. Nothing here is a credential value:
//! a non-decoy service names a file in the credentials directory, a secret in the
//! secret store, an OAuth app, or a per-request issuer, and says
//! where on the request the value goes. A service may name a built-in
//! template (see `templates`) for the host, placement, and tools it leaves
//! out.

mod session_templates;
mod templates;

pub(super) use session_templates::SessionTemplate;

use super::issuer::CredentialIssuer;
use super::spend::{Limits, Meter};

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::canary::Canary;
use crate::identities::valid_env_name;
use crate::secrets::valid_name;

pub use crate::permission::Permission;

/// What a matching rule does. Several rules may match; see `policy`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum Action {
    Block,
    Approval,
    Allow,
    RateLimit { max_requests: u64, window_secs: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tool {
    pub name: String,
    pub methods: Vec<String>,
    pub path: String,
    pub permission: Permission,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonEquals {
    pub pointer: String,
    pub value: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Rule {
    pub name: String,
    pub methods: Vec<String>,
    pub path: String,
    pub action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_equals: Option<JsonEquals>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graphql_operation: Option<String>,
}

impl Rule {
    pub(super) fn needs_body(&self) -> bool {
        self.json_equals.is_some() || self.graphql_operation.is_some()
    }
}

/// Where a rule is written, which is also what it covers. The policy checks
/// global rules, then vault rules, then service rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleScope {
    /// The trust file's top-level `rules`: every service in every vault.
    Global,
    /// A vault's `rules`: every service in that vault.
    Vault,
    /// A service's `rules`: that service.
    Service,
}

impl RuleScope {
    /// `global`, `vault`, or `service`, as the check route reports it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Vault => "vault",
            Self::Service => "service",
        }
    }

    /// How a message names the rule. A service rule keeps its bare name, as
    /// before global and vault rules existed.
    pub fn label(self, name: &str) -> String {
        match self {
            Self::Global => format!("global rule {name}"),
            Self::Vault => format!("vault rule {name}"),
            Self::Service => name.to_string(),
        }
    }
}

/// Where a credential value comes from. It is read on each request, after
/// the policy says to send it, and is not kept here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Source {
    /// A file in the credentials directory.
    File(String),
    /// A secret name in the secret store.
    SecretStore(String),
    /// An access token minted from the refresh token of this OAuth app.
    OAuth(String),
    /// An operator-bound issuer. No result is shared between requests.
    Mint(Box<CredentialIssuer>),
}

/// Where the value goes on the upstream request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Placement {
    /// `name: prefix + value`, replacing any client copy of that header.
    Header { name: String, prefix: String },
    /// `param=value` in the query, replacing any client copy of `param`.
    Query { param: String },
    /// `before + value + after`, placed before the request path.
    PathTemplate { before: String, after: String },
    /// `Authorization: Basic` with this user and the value as the password.
    Basic { user: String },
    /// The issuer fixes how the request is authenticated.
    Issued,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Credential {
    pub source: Source,
    pub placement: Placement,
}

impl Credential {
    /// The request header this credential sets. A client copy is dropped.
    pub fn header(&self) -> Option<&str> {
        match &self.placement {
            Placement::Header { name, .. } => Some(name),
            Placement::Basic { .. } | Placement::Issued => Some("authorization"),
            Placement::Query { .. } | Placement::PathTemplate { .. } => None,
        }
    }

    /// A bounded source label for the audit log.
    pub fn source_kind(&self) -> &'static str {
        match self.source {
            Source::File(_) => "file",
            Source::SecretStore(_) => "secret_store",
            Source::OAuth(_) => "oauth",
            Source::Mint(_) => "mint",
        }
    }
}

/// A decoy cannot carry a source or produce an injection. Keep the serialized
/// form of real credentials unchanged for existing session fingerprints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ServiceAuth {
    Credential(Credential),
    Canary(Canary),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Service {
    /// Present only for an MCP-only service. Part of the grant fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) mcp_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) spend: Option<Meter>,
    /// Keep existing service fingerprints when the option is absent.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub two_person: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub step_up: bool,
    /// Fingerprint of the resolved definition, computed once at load.
    #[serde(skip)]
    pub(super) basis: String,
    pub name: String,
    pub host: String,
    pub scheme: String,
    #[serde(rename = "credential")]
    pub auth: ServiceAuth,
    pub permission: Permission,
    pub tools: Vec<Tool>,
    pub rules: Vec<Rule>,
    /// Replace well-known token formats in this service's responses, as
    /// well as the injected value. The value is always replaced.
    pub scrub_patterns: bool,
}

impl Service {
    /// The minimum for permissions shown before path-specific rules apply.
    pub(super) fn effective_permission(&self, permission: Permission) -> Permission {
        if self.two_person || self.step_up {
            permission.stricter(Permission::Approval)
        } else {
            permission
        }
    }
}

impl Service {
    pub fn credential(&self) -> Option<&Credential> {
        match &self.auth {
            ServiceAuth::Credential(credential) => Some(credential),
            ServiceAuth::Canary(_) => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vault {
    pub name: String,
    pub run_services: Vec<String>,
    pub(super) session_templates: Vec<SessionTemplate>,
    pub(super) session_spend: Option<Limits>,
    pub(super) approvers: Approvers,
    pub services: Vec<Service>,
    pub ssh_keys: Vec<super::ssh_keys::SshKey>,
    pub anomalies: Anomalies,
    /// Checked for every service in this vault, after the global rules and
    /// before the service's own. Never an allow.
    pub rules: Vec<Rule>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anomalies {
    #[serde(default)]
    pub new_host: bool,
    #[serde(default, deserialize_with = "parse_limit")]
    pub requests_per_minute: Option<u16>,
    #[serde(default, deserialize_with = "parse_hours")]
    pub off_hours_utc: Option<Hours>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hours {
    pub start: u8,
    pub end: u8,
}

// A missing check is off; an explicitly supplied null is not a setting.
fn parse_limit<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<u16>, D::Error> {
    u16::deserialize(input).map(Some)
}

fn parse_hours<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<Hours>, D::Error> {
    anomaly_object(input).map(Some)
}

// Derived structs also accept positional arrays. Require named settings,
// keeping duplicate-key checks and keeping bad keys/values out of reload logs.
fn anomaly_object<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<T, D::Error> {
    object(input).map_err(|_| {
        serde::de::Error::custom("invalid anomalies: check new_host, requests_per_minute and off_hours_utc (start and end)")
    })
}

pub(super) fn object<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<T, D::Error> {
    use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    input.deserialize_map(Object(std::marker::PhantomData))
}

/// How boopie proves to the token endpoint that it is the OAuth client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    /// `Authorization: Basic` of the client id and secret (the default).
    Basic,
    /// `client_id` and `client_secret` in the form body.
    Post,
    /// A public client: `client_id` in the form body, and no secret.
    Public,
}

/// An OAuth app the operator registered with a provider. The client secret
/// is a credential file or a secret-store name, never a value here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthApp {
    pub name: String,
    pub authorize_url: String,
    pub token_url: String,
    pub issuer: Option<String>,
    pub revocation_url: Option<String>,
    pub api_hosts: Vec<String>,
    pub client_id: String,
    pub client_secret: Option<Source>,
    pub client_auth: ClientAuth,
    pub scopes: Vec<String>,
    /// Extra parameters for the consent link, such as `access_type=offline`.
    pub authorize_params: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustConfig {
    pub intercept_https: bool,
    pub vaults: Vec<Vault>,
    pub oauth_apps: Vec<OAuthApp>,
    /// Checked for every service in every vault, before any other rule.
    /// Never an allow.
    pub rules: Vec<Rule>,
}

impl TrustConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 256 * 1024 {
            return Err("trust config is larger than 256 KiB".into());
        }
        let raw: RawConfig = serde_json::from_slice(bytes).map_err(|e| {
            format!(
                "trust config: {e} (line {}, column {})",
                e.line(),
                e.column()
            )
        })?;
        raw.into_config()
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let mut file = File::open(path)
            .map_err(|e| format!("{}: cannot read ({})", path.display(), e.kind()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| format!("{}: cannot read ({})", path.display(), e.kind()))?;
        Self::parse(&bytes)
    }

    pub fn vault(&self, name: &str) -> Option<&Vault> {
        self.vaults.iter().find(|v| v.name == name)
    }

    pub fn service<'a>(&'a self, vault: &str, service: &str) -> Option<&'a Service> {
        self.vault(vault)?
            .services
            .iter()
            .find(|s| s.name == service)
    }

    pub fn ssh_key<'a>(&'a self, vault: &str, name: &str) -> Option<&'a super::ssh_keys::SshKey> {
        self.vault(vault)?.ssh_keys.iter().find(|k| k.name == name)
    }

    pub fn oauth_app(&self, name: &str) -> Option<&OAuthApp> {
        self.oauth_apps.iter().find(|app| app.name == name)
    }

    /// True when a service's credential, or an OAuth app's client secret,
    /// comes from the secret store.
    pub fn uses_secret_store(&self) -> bool {
        self.vaults
            .iter()
            .flat_map(|vault| &vault.services)
            .filter_map(Service::credential)
            .any(|credential| match &credential.source {
                Source::Mint(issuer) => matches!(issuer.key().source(), Source::SecretStore(_)),
                source => matches!(source, Source::SecretStore(_)),
            })
            || self
                .oauth_apps
                .iter()
                .any(|app| matches!(app.client_secret, Some(Source::SecretStore(_))))
            || self.vaults.iter().flat_map(|vault| &vault.ssh_keys).any(|key| {
                matches!(key.source, Source::SecretStore(_))
            })
    }
}

/// Split a service authority without treating the final colon in `[::1]` as a port.
fn host_port(raw: &str) -> (&str, Option<&str>) {
    match raw.rsplit_once(':') {
        Some((name, port)) if !raw.ends_with(']') => (name, Some(port)),
        _ => (raw, None),
    }
}

fn loopback(host: &str) -> bool {
    matches!(host, "localhost" | "[::1]")
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Lowercase `host[:port]` with `:80` removed. The only bracketed host
/// accepted is the IPv6 loopback literal.
pub fn canonical_host(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 253 || !raw.is_ascii() {
        return Err("host must be a lowercase hostname, with an optional :port".into());
    }
    if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("host must be lowercase".into());
    }
    let (name, port) = host_port(raw);
    if name != "[::1]" && !valid_hostname(name) {
        return Err("host must be a lowercase hostname, with an optional :port".into());
    }
    if let Some(port) = port {
        if port.is_empty() {
            return Err("host must be a lowercase hostname, with an optional :port".into());
        }
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err("port must be a number".into());
        }
        let port_n: u16 = port
            .parse()
            .map_err(|_| "port must be 1 to 65535".to_string())?;
        if port_n == 0 {
            return Err("port must be 1 to 65535".into());
        }
        if port_n != 80 {
            return Ok(format!("{name}:{port_n}"));
        }
    }
    Ok(name.to_string())
}

fn valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    if name.contains("..") {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// `*` matches any run of bytes, including slashes. Linear in the pattern
/// and the path, so a long agent path cannot blow the stack.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    let pat = pattern.as_bytes();
    let text = path.as_bytes();
    let mut prev = vec![false; text.len() + 1];
    prev[0] = true;
    for &pc in pat {
        let mut cur = vec![false; text.len() + 1];
        if pc == b'*' {
            cur[0] = prev[0];
            for j in 0..text.len() {
                cur[j + 1] = cur[j] || prev[j + 1];
            }
        } else {
            for j in 0..text.len() {
                if prev[j] && pc == text[j] {
                    cur[j + 1] = true;
                }
            }
        }
        prev = cur;
    }
    prev[text.len()]
}

pub fn method_ok(methods: &[String], method: &str) -> bool {
    methods.is_empty() || methods.iter().any(|m| m.eq_ignore_ascii_case(method))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    intercept_https: bool,
    vaults: Vec<RawVault>,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    oauth_apps: Vec<RawOAuthApp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOAuthApp {
    name: String,
    authorize_url: String,
    token_url: String,
    issuer: Option<String>,
    revocation_url: Option<String>,
    api_hosts: Vec<String>,
    client_id: String,
    #[serde(default)]
    client_secret: Option<RawSecretSource>,
    #[serde(default)]
    client_auth: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    authorize_params: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecretSource {
    #[serde(default)]
    value_file: Option<String>,
    #[serde(default)]
    secret: Option<String>,
}

/// Omission preserves the login gate's audience. An explicit empty or
/// null list must never accidentally select that default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub(super) struct Approvers(std::collections::BTreeSet<String>);

impl TryFrom<Vec<String>> for Approvers {
    type Error = &'static str;

    fn try_from(values: Vec<String>) -> Result<Self, Self::Error> {
        let mut list = Self::default();
        for value in values {
            let key = crate::gate::voter_key(&value).ok_or("invalid approver")?;
            if !list.0.insert(key) {
                return Err("duplicate approver");
            }
        }
        if list.0.is_empty() {
            return Err("approvers must not be empty");
        }
        Ok(list)
    }
}

impl Approvers {
    pub(super) fn restricted(&self) -> bool {
        !self.0.is_empty()
    }

    pub(super) fn allows(&self, actor: &str, requires_voter: bool) -> bool {
        if !self.restricted() && !requires_voter {
            return true;
        }
        crate::gate::voter_key(actor).is_some_and(|key| !self.restricted() || self.0.contains(&key))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVault {
    name: String,
    #[serde(default)]
    run_services: Vec<String>,
    #[serde(default, deserialize_with = "session_templates::objects")]
    session_templates: Vec<SessionTemplate>,
    #[serde(default, deserialize_with = "super::spend::setting")]
    session_spend: Option<Limits>,
    #[serde(default, deserialize_with = "anomaly_object")]
    anomalies: Anomalies,
    #[serde(default)]
    approvers: Approvers,
    #[serde(default)]
    services: Vec<RawService>,
    #[serde(default)]
    ssh_keys: Vec<super::ssh_keys::RawSshKey>,
    #[serde(default)]
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    name: String,
    #[serde(default, deserialize_with = "parse_mcp_path")]
    mcp_path: Option<String>,
    #[serde(default, deserialize_with = "super::spend::setting")]
    spend: Option<Meter>,
    #[serde(default)]
    two_person: bool,
    #[serde(default)]
    step_up: bool,
    #[serde(default)]
    template: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
    credential: Option<RawCredential>,
    #[serde(default, deserialize_with = "crate::canary::parse")]
    canary: Option<Canary>,
    permission: Permission,
    /// `None` takes the template's tools; `[]` means no tools.
    #[serde(default)]
    tools: Option<Vec<RawTool>>,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    scrub_patterns: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential {
    #[serde(default)]
    placement: Option<String>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    param: Option<String>,
    #[serde(default)]
    template: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    value_file: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    oauth: Option<String>,
    #[serde(default, deserialize_with = "parse_mint")]
    mint: Option<Box<CredentialIssuer>>,
}

// Never quote a misplaced inline key or an issuer response in a config error.
fn parse_mint<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Box<CredentialIssuer>>, D::Error> {
    CredentialIssuer::deserialize(input)
        .map(|issuer| Some(Box::new(issuer)))
        .map_err(|_| serde::de::Error::custom("invalid credential.mint fields"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTool {
    name: String,
    #[serde(default)]
    methods: Vec<String>,
    path: String,
    permission: Permission,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    name: String,
    #[serde(default)]
    methods: Vec<String>,
    path: String,
    action: String,
    #[serde(default, deserialize_with = "present")]
    json_equals: Option<JsonEquals>,
    #[serde(default, deserialize_with = "present")]
    graphql_operation: Option<String>,
    #[serde(default)]
    max_requests: Option<u64>,
    #[serde(default)]
    window_secs: Option<u64>,
}

// Missing is fine; explicit null must not silently remove a constraint.
// Don't echo predicate values or parser diagnostics into reload logs.
pub(super) fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(de)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("invalid body field"))
}

impl RawConfig {
    fn into_config(self) -> Result<TrustConfig, String> {
        if self.oauth_apps.len() > 64 {
            return Err("oauth_apps: at most 64 apps".into());
        }
        let mut app_names = HashSet::new();
        let mut oauth_apps = Vec::with_capacity(self.oauth_apps.len());
        for (i, app) in self.oauth_apps.into_iter().enumerate() {
            let label = format!("oauth_apps[{i}]");
            if !app_names.insert(app.name.clone()) {
                return Err(format!("{label}: app name {} is used twice", app.name));
            }
            oauth_apps.push(app.into_app(&label)?);
        }
        let mut names = HashSet::new();
        // One form and one live CSRF proof per template on the new-session page.
        if self
            .vaults
            .iter()
            .map(|v| v.session_templates.len())
            .sum::<usize>()
            > 64
        {
            return Err("session_templates: at most 64 across all vaults".into());
        }
        let mut vaults = Vec::with_capacity(self.vaults.len());
        for (i, vault) in self.vaults.into_iter().enumerate() {
            let label = format!("vaults[{i}]");
            if !names.insert(vault.name.clone()) {
                return Err(format!("{label}: vault name {} is used twice", vault.name));
            }
            let vault = vault.into_vault(&label)?;
            for (j, service) in vault.services.iter().enumerate() {
                if let Some(credential) = service.credential()
                    && let Source::OAuth(name) = &credential.source
                {
                    let field = format!("{label}.services[{j}].credential.oauth");
                    let app = oauth_apps
                        .iter()
                        .find(|app| app.name == *name)
                        .ok_or_else(|| format!("{field}: no OAuth app is named {name}"))?;
                    if !app.api_hosts.contains(&service.host) {
                        return Err(format!("{field}: service host is not in {name}.api_hosts"));
                    }
                    // Check the effective service, including all template defaults.
                    if service.scheme != "https" && !loopback(host_port(&service.host).0) {
                        return Err(format!("{field}: OAuth requires https except on loopback"));
                    }
                    let Some(header) = credential.header() else {
                        return Err(format!("{field}: OAuth requires header or basic placement"));
                    };
                    // Host and forwarded host headers can also become part of
                    // an echoed URL. Keep proxy-controlled headers off limits.
                    if !super::proxy::forward_request_header(header, None) {
                        return Err(format!(
                            "{field}: proxy-controlled header cannot carry OAuth credentials"
                        ));
                    }
                }
            }
            vaults.push(vault);
        }
        // A signing or issuer key must not also be released by a plain
        // service or sent to an OAuth endpoint, even in another vault.
        let services = vaults
            .iter()
            .flat_map(|v| &v.services)
            .filter_map(Service::credential);
        for service in services.clone() {
            if let Source::Mint(issuer) = &service.source {
                let key = issuer.key().source();
                if services.clone().any(|s| match &s.source {
                    Source::Mint(other) => {
                        issuer.kind() != other.kind() && issuer.key() == other.key()
                    }
                    source => *source == key,
                }) || oauth_apps
                    .iter()
                    .any(|app| app.client_secret.as_ref() == Some(&key))
                {
                    return Err(
                        "issuer keys cannot also be used for a different credential role".into(),
                    );
                }
            }
        }
        let rules = parse_rules(self.rules, "rules", RuleScope::Global)?;
        Ok(TrustConfig {
            intercept_https: self.intercept_https,
            vaults,
            rules,
            oauth_apps,
        })
    }
}

/// Parameters boopie sets on the consent link itself.
const RESERVED_AUTHORIZE_PARAMS: [&str; 7] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
];

impl RawOAuthApp {
    fn into_app(self, label: &str) -> Result<OAuthApp, String> {
        if !valid_name(&self.name) {
            return Err(format!(
                "{label}.name: must be 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
            ));
        }
        let authorize_url = oauth_url(&self.authorize_url, false)
            .map_err(|e| format!("{label}.authorize_url: {e}"))?;
        let token_url =
            oauth_url(&self.token_url, true).map_err(|e| format!("{label}.token_url: {e}"))?;
        if let Some(issuer) = &self.issuer {
            // Preserve the exact RFC 9207 comparison string.
            oauth_url(issuer, false).map_err(|e| format!("{label}.issuer: {e}"))?;
        }
        let revocation_url = self
            .revocation_url
            .as_deref()
            .map(|url| oauth_url(url, false))
            .transpose()
            .map_err(|e| format!("{label}.revocation_url: {e}"))?;
        if self.api_hosts.is_empty() {
            return Err(format!(
                "{label}.api_hosts: must list at least one API host"
            ));
        }
        let api_hosts = self
            .api_hosts
            .iter()
            .map(|host| canonical_host(host))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{label}.api_hosts: {e}"))?;
        if self.client_id.is_empty()
            || self.client_id.len() > 256
            || !self.client_id.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(format!(
                "{label}.client_id: must be 1-256 visible ASCII characters, without spaces"
            ));
        }
        let client_secret = match self.client_secret {
            None => None,
            Some(raw) => Some(
                secret_source(raw.value_file, raw.secret)
                    .map_err(|e| format!("{label}.client_secret{e}"))?,
            ),
        };
        let client_auth = match (self.client_auth.as_deref(), client_secret.is_some()) {
            (None | Some("basic"), true) => ClientAuth::Basic,
            (Some("post"), true) => ClientAuth::Post,
            (None, false) => ClientAuth::Public,
            (Some("basic" | "post"), false) => {
                return Err(format!(
                    "{label}.client_auth: only used with a client_secret"
                ));
            }
            (Some(_), _) => {
                return Err(format!("{label}.client_auth: must be basic or post"));
            }
        };
        if self.scopes.len() > 32 {
            return Err(format!("{label}.scopes: at most 32 scopes"));
        }
        let mut scopes: Vec<String> = Vec::with_capacity(self.scopes.len());
        for scope in self.scopes {
            if scope.is_empty()
                || scope.len() > 128
                || !scope
                    .bytes()
                    .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
            {
                return Err(format!(
                    "{label}.scopes: each scope is 1-128 visible ASCII characters, without spaces, quotes, or backslashes"
                ));
            }
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        if self.authorize_params.len() > 16 {
            return Err(format!("{label}.authorize_params: at most 16 parameters"));
        }
        let mut authorize_params = Vec::with_capacity(self.authorize_params.len());
        for (key, value) in self.authorize_params {
            if !valid_param(&key) {
                return Err(format!(
                    "{label}.authorize_params: a name must be 1-64 of A-Z a-z 0-9 - . _ ~"
                ));
            }
            if RESERVED_AUTHORIZE_PARAMS.contains(&key.as_str()) {
                return Err(format!(
                    "{label}.authorize_params.{key}: boopie sets this parameter itself"
                ));
            }
            if value.is_empty()
                || value.len() > 256
                || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
            {
                return Err(format!(
                    "{label}.authorize_params.{key}: must be 1-256 visible ASCII characters"
                ));
            }
            authorize_params.push((key, value));
        }
        Ok(OAuthApp {
            name: self.name,
            authorize_url,
            token_url,
            issuer: self.issuer,
            revocation_url,
            api_hosts,
            client_id: self.client_id,
            client_secret,
            client_auth,
            scopes,
            authorize_params,
        })
    }
}

/// `https://host[:port]/path`, or `http://` to a loopback address for a
/// provider on the same host. No user, query, or fragment.
fn oauth_url(raw: &str, token_endpoint: bool) -> Result<String, &'static str> {
    const SHAPE: &str = "must be an https:// URL (only token_url allows loopback http://), \
with no user, query, or fragment, at most 512 characters";
    if raw.len() > 512 || !raw.bytes().all(|b| b.is_ascii_graphic()) || raw.contains('\\') {
        return Err(SHAPE);
    }
    let url = reqwest::Url::parse(raw).map_err(|_| SHAPE)?;
    let host = url.host_str().ok_or(SHAPE)?;
    let scheme_ok =
        url.scheme() == "https" || (token_endpoint && url.scheme() == "http" && loopback(host));
    if !scheme_ok
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err(SHAPE);
    }
    Ok(url.as_str().to_string())
}

/// `value_file` or `secret`, exactly one. The error starts with the field.
fn secret_source(value_file: Option<String>, secret: Option<String>) -> Result<Source, String> {
    match (value_file, secret) {
        (Some(file), None) => {
            if !valid_name(&file) {
                return Err(".value_file: must be a file name, not a path".into());
            }
            crate::sealed::check_name(&file).map_err(|e| format!(".value_file: {e}"))?;
            if file == super::break_glass::SEED {
                return Err(".value_file: reserved for operator approvals".into());
            }
            Ok(Source::File(file))
        }
        (None, Some(name)) => {
            if !valid_env_name(&name) {
                return Err(
                    ".secret: must be 1-64 of A-Z a-z 0-9 _, not starting with a digit".into(),
                );
            }
            Ok(Source::SecretStore(name))
        }
        _ => Err(": set exactly one of value_file or secret".into()),
    }
}

/// One scope's rules. Names are unique within the scope; the same name may
/// be used in another scope, and is a different rule there.
fn parse_rules(raw: Vec<RawRule>, label: &str, scope: RuleScope) -> Result<Vec<Rule>, String> {
    // A request can scan three lists while holding the session lock.
    const MAX_RULES: usize = 256;
    if raw.len() > MAX_RULES {
        return Err(format!(
            "{label}: at most {MAX_RULES} {} rules are allowed",
            scope.as_str()
        ));
    }
    let mut names = HashSet::new();
    let mut rules = Vec::with_capacity(raw.len());
    for (i, rule) in raw.into_iter().enumerate() {
        let rlabel = format!("{label}[{i}]");
        if !names.insert(rule.name.clone()) {
            return Err(format!("{rlabel}: rule name {} is used twice", rule.name));
        }
        let rule = rule.into_rule(&rlabel)?;
        if scope != RuleScope::Service && rule.action == Action::Allow {
            return Err(format!(
                "{rlabel}.action: allow is only for a service's rules; a {} rule can block, \
ask for approval, or rate limit",
                scope.as_str()
            ));
        }
        rules.push(rule);
    }
    Ok(rules)
}

impl RawVault {
    fn into_vault(self, label: &str) -> Result<Vault, String> {
        if !valid_name(&self.name) {
            return Err(format!(
                "{label}.name: must be 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
            ));
        }
        let mut names = HashSet::new();
        let mut hosts = HashSet::new();
        let mut services = Vec::with_capacity(self.services.len());
        for (i, service) in self.services.into_iter().enumerate() {
            let slabel = format!("{label}.services[{i}]");
            if !names.insert(service.name.clone()) {
                return Err(format!(
                    "{slabel}: service name {} is used twice in this vault",
                    service.name
                ));
            }
            let mut service = service.into_service(&slabel)?;
            if service.two_person && self.approvers.0.len() == 1 {
                return Err(format!("{slabel}: two_person needs at least two approvers"));
            }
            if let Some(meter) = service.spend {
                if service.scheme != "https" && !loopback(host_port(&service.host).0) {
                    return Err(format!("{slabel}.spend requires https except on loopback"));
                }
                meter
                    .validate(&service, self.session_spend)
                    .map_err(|e| format!("{slabel}.spend: {e}"))?;
            }
            service.basis = super::policy::basis(&service, &self.approvers.0);
            if !hosts.insert(service.host.clone()) {
                return Err(format!(
                    "{slabel}: host {} is used twice in this vault",
                    service.host
                ));
            }
            services.push(service);
        }
        let rules = parse_rules(self.rules, &format!("{label}.rules"), RuleScope::Vault)?;
        if let Some(limit) = self.anomalies.requests_per_minute
            && !(1..=10_000).contains(&limit)
        {
            return Err(format!(
                "{label}.anomalies.requests_per_minute: must be 1 to 10000"
            ));
        }
        if let Some(hours) = self.anomalies.off_hours_utc
            && (hours.start >= 24 || hours.end >= 24 || hours.start == hours.end)
        {
            return Err(format!(
                "{label}.anomalies.off_hours_utc: start and end must be different hours from 0 to 23"
            ));
        }
        for service in &self.run_services {
            if !names.remove(service) {
                return Err(format!("{label}.run_services: unknown or repeated service"));
            }
        }
        if self
            .session_spend
            .is_some_and(|limits| limits.empty() || !services.iter().any(|s| s.spend.is_some()))
        {
            return Err(format!(
                "{label}.session_spend needs a cap and a metered service"
            ));
        }
        session_templates::validate(&self.session_templates, &services, label)?;
        let ssh_keys = super::ssh_keys::parse_keys(self.ssh_keys, label)?;
        let vault_two_person = services.iter().any(|s| s.two_person);
        for key in &ssh_keys {
            let needs = key.hosts.iter().any(|h| h.two_person)
                || key.repos.iter().any(|r| r.two_person)
                || vault_two_person;
            if needs && self.approvers.0.len() < 2 {
                return Err(format!(
                    "{label}.ssh_keys.{}: two_person needs at least two approvers",
                    key.name
                ));
            }
        }
        Ok(Vault {
            name: self.name,
            session_templates: self.session_templates,
            run_services: self.run_services,
            session_spend: self.session_spend,
            approvers: self.approvers,
            anomalies: self.anomalies,
            services,
            ssh_keys,
            rules,
        })
    }
}

// An explicit null must not turn an MCP-only endpoint into an ordinary
// HTTP service. Never echo a misplaced credential into reload diagnostics.
fn parse_mcp_path<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("invalid mcp_path"))
}

impl RawService {
    fn into_service(mut self, label: &str) -> Result<Service, String> {
        if !valid_name(&self.name) {
            return Err(format!(
                "{label}.name: must be 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
            ));
        }
        templates::apply(&mut self, label)?;
        let from_template = if self.template.is_some() {
            "; the template has no default host"
        } else {
            ""
        };
        let raw_host = self
            .host
            .ok_or_else(|| format!("{label}.host: required{from_template}"))?;
        let scheme = self
            .scheme
            .ok_or_else(|| format!("{label}.scheme: required"))?
            .to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(format!("{label}.scheme: must be http or https"));
        }
        let host = canonical_host(&raw_host).map_err(|e| format!("{label}.host: {e}"))?;
        let auth = match (self.credential, self.canary) {
            (Some(raw), None) => {
                let credential = raw.into_credential(&format!("{label}.credential"))?;
                if let Source::Mint(issuer) = &credential.source {
                    issuer
                        .validate(&scheme, &host)
                        .map_err(|e| format!("{label}.credential.mint: {e}"))?;
                }
                ServiceAuth::Credential(credential)
            }
            (None, Some(action)) => ServiceAuth::Canary(action),
            _ => return Err(format!("{label}: set exactly one of credential or canary")),
        };
        let raw_tools = self.tools.unwrap_or_default();
        let mut tool_names = HashSet::new();
        let mut tools = Vec::with_capacity(raw_tools.len());
        for (i, tool) in raw_tools.into_iter().enumerate() {
            let tlabel = format!("{label}.tools[{i}]");
            if !tool_names.insert(tool.name.clone()) {
                return Err(format!("{tlabel}: tool name {} is used twice", tool.name));
            }
            tools.push(tool.into_tool(&tlabel)?);
        }
        let rules = parse_rules(self.rules, &format!("{label}.rules"), RuleScope::Service)?;
        if let Some(path) = &self.mcp_path {
            if scheme != "https" && !loopback(host_port(&host).0) {
                return Err(format!(
                    "{label}.mcp_path requires https except on loopback"
                ));
            }
            if !path.starts_with('/')
                || path.len() > 128
                || path.contains("//")
                || path.split('/').any(|s| matches!(s, "." | ".."))
                || !path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
            {
                return Err(format!("{label}.mcp_path: expected a fixed absolute path"));
            }
            if self.permission != Permission::Never
                || self.template.is_some()
                || self.spend.is_some()
                || rules.iter().any(|r| r.action == Action::Allow)
                || !(1..=128).contains(&tools.len())
                || tools
                    .iter()
                    .any(|t| t.methods != ["POST"] || &t.path != path)
            {
                return Err(format!(
                    "{label}: MCP needs permission never and 1-128 POST tools at mcp_path; no template, spend or allow rules"
                ));
            }
            let supported = matches!(&auth, ServiceAuth::Credential(c)
                if matches!(c.source, Source::File(_) | Source::SecretStore(_))
                    && (matches!(c.placement, Placement::Basic { .. })
                        || matches!(c.header(), Some("authorization" | "x-api-key"))));
            if !supported {
                return Err(format!(
                    "{label}: MCP needs a file or store credential using basic, authorization or x-api-key"
                ));
            }
        }
        Ok(Service {
            mcp_path: self.mcp_path,
            spend: self.spend,
            two_person: self.two_person,
            step_up: self.step_up,
            basis: String::new(),
            name: self.name,
            host,
            scheme,
            auth,
            permission: self.permission,
            tools,
            rules,
            scrub_patterns: self.scrub_patterns.unwrap_or(true),
        })
    }
}

impl RawCredential {
    /// True when any field that says where the value goes is set.
    fn has_placement(&self) -> bool {
        self.placement.is_some()
            || self.header.is_some()
            || self.prefix.is_some()
            || self.param.is_some()
            || self.template.is_some()
            || self.user.is_some()
    }

    fn into_credential(self, label: &str) -> Result<Credential, String> {
        if self.mint.is_some()
            && (self.has_placement()
                || self.value_file.is_some()
                || self.secret.is_some()
                || self.oauth.is_some())
        {
            return Err(format!(
                "{label}: mint cannot be combined with another source or placement"
            ));
        }
        if let Some(issuer) = self.mint {
            return Ok(Credential {
                source: Source::Mint(issuer),
                placement: Placement::Issued,
            });
        }
        let source = match (self.value_file, self.secret, self.oauth) {
            (None, None, Some(app)) => {
                if !valid_name(&app) {
                    return Err(format!("{label}.oauth: must name an OAuth app"));
                }
                Source::OAuth(app)
            }
            (file, secret, None) if file.is_some() != secret.is_some() => {
                secret_source(file, secret).map_err(|e| format!("{label}{e}"))?
            }
            _ => {
                return Err(format!(
                    "{label}: set exactly one of value_file, secret, or oauth, or use mint alone"
                ));
            }
        };
        let kind = self.placement.as_deref().unwrap_or("header");
        let fields = [
            ("header", self.header.is_some(), kind == "header"),
            ("prefix", self.prefix.is_some(), kind == "header"),
            ("param", self.param.is_some(), kind == "query"),
            ("template", self.template.is_some(), kind == "path_template"),
            ("user", self.user.is_some(), kind == "basic"),
        ];
        if !matches!(kind, "header" | "query" | "path_template" | "basic") {
            return Err(format!(
                "{label}.placement: must be header, query, path_template, or basic"
            ));
        }
        if let Some((field, _, _)) = fields.iter().find(|(_, set, allowed)| *set && !allowed) {
            return Err(format!("{label}.{field}: not used with placement {kind}"));
        }
        let placement = match kind {
            "header" => {
                let name = self
                    .header
                    .ok_or_else(|| format!("{label}.header: required for placement header"))?;
                if !valid_header(&name) {
                    return Err(format!(
                        "{label}.header: must be 1-64 lowercase letters, digits, or -"
                    ));
                }
                let prefix = self.prefix.unwrap_or_default();
                if prefix.len() > 64 || !prefix.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                    return Err(format!(
                        "{label}.prefix: must be at most 64 visible ASCII characters"
                    ));
                }
                Placement::Header { name, prefix }
            }
            "query" => {
                let param = self
                    .param
                    .ok_or_else(|| format!("{label}.param: required for placement query"))?;
                if !valid_param(&param) {
                    return Err(format!(
                        "{label}.param: must be 1-64 of A-Z a-z 0-9 - . _ ~"
                    ));
                }
                Placement::Query { param }
            }
            "path_template" => {
                let template = self.template.ok_or_else(|| {
                    format!("{label}.template: required for placement path_template")
                })?;
                let (before, after) =
                    split_template(&template).map_err(|e| format!("{label}.template: {e}"))?;
                Placement::PathTemplate { before, after }
            }
            _ => {
                let user = self
                    .user
                    .ok_or_else(|| format!("{label}.user: required for placement basic"))?;
                if user.len() > 64
                    || !user
                        .bytes()
                        .all(|b| (0x20..=0x7e).contains(&b) && b != b':')
                {
                    return Err(format!(
                        "{label}.user: must be at most 64 visible ASCII characters, without :"
                    ));
                }
                Placement::Basic { user }
            }
        };
        Ok(Credential { source, placement })
    }
}

/// A query parameter name that needs no percent-encoding.
fn valid_param(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// `/bot{value}` becomes (`/bot`, ``). The text around `{value}` is plain
/// path characters, so the only thing the request can change is the value.
fn split_template(template: &str) -> Result<(String, String), &'static str> {
    const SHAPE: &str = "must start with /, hold {value} once, and otherwise use only \
A-Z a-z 0-9 / - . _ ~, at most 128 characters";
    if template.len() > 128 || !template.starts_with('/') {
        return Err(SHAPE);
    }
    let Some((before, after)) = template.split_once("{value}") else {
        return Err(SHAPE);
    };
    let plain = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~'))
    };
    if !plain(before) || !plain(after) {
        return Err(SHAPE);
    }
    if template.ends_with('/') || template.contains("//") {
        return Err("must not end with / or contain //");
    }
    if template.split('/').any(|seg| seg == "." || seg == "..") {
        return Err("must not have a . or .. segment");
    }
    Ok((before.to_string(), after.to_string()))
}

impl RawTool {
    fn into_tool(self, label: &str) -> Result<Tool, String> {
        if !valid_name(&self.name) {
            return Err(format!(
                "{label}.name: must be 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
            ));
        }
        Ok(Tool {
            name: self.name,
            methods: normalize_methods(&self.methods)
                .map_err(|e| format!("{label}.methods: {e}"))?,
            path: check_pattern(&self.path).map_err(|e| format!("{label}.path: {e}"))?,
            permission: self.permission,
        })
    }
}

impl RawRule {
    fn into_rule(self, label: &str) -> Result<Rule, String> {
        if !valid_name(&self.name) {
            return Err(format!(
                "{label}.name: must be 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
            ));
        }
        let methods =
            normalize_methods(&self.methods).map_err(|e| format!("{label}.methods: {e}"))?;
        let path = check_pattern(&self.path).map_err(|e| format!("{label}.path: {e}"))?;
        let action = match self.action.as_str() {
            "block" => {
                reject_rate_fields(label, self.max_requests, self.window_secs)?;
                Action::Block
            }
            "approval" => {
                reject_rate_fields(label, self.max_requests, self.window_secs)?;
                Action::Approval
            }
            "allow" => {
                reject_rate_fields(label, self.max_requests, self.window_secs)?;
                Action::Allow
            }
            "rate_limit" => {
                let max_requests = self.max_requests.ok_or_else(|| {
                    format!("{label}.max_requests: required when action is rate_limit")
                })?;
                let window_secs = self.window_secs.ok_or_else(|| {
                    format!("{label}.window_secs: required when action is rate_limit")
                })?;
                if !(1..=1_000_000).contains(&max_requests) {
                    return Err(format!("{label}.max_requests: must be 1 to 1000000"));
                }
                if !matches!(window_secs, 60 | 3600 | 86400) {
                    return Err(format!("{label}.window_secs: must be 60, 3600, or 86400"));
                }
                Action::RateLimit {
                    max_requests,
                    window_secs,
                }
            }
            _ => {
                return Err(format!(
                    "{label}.action: must be block, approval, allow, or rate_limit"
                ));
            }
        };
        if self.json_equals.as_ref().is_some_and(|test| !test.valid()) {
            return Err(format!(
                "{label}.json_equals: expected a bounded JSON pointer and a nonempty string, boolean or safe integer"
            ));
        }
        if self
            .graphql_operation
            .as_deref()
            .is_some_and(|name| !super::body::valid_name(name))
        {
            return Err(format!(
                "{label}.graphql_operation: expected a GraphQL name of 1-128 bytes"
            ));
        }
        Ok(Rule {
            name: self.name,
            methods,
            path,
            action,
            json_equals: self.json_equals,
            graphql_operation: self.graphql_operation,
        })
    }
}

fn reject_rate_fields(
    label: &str,
    max_requests: Option<u64>,
    window_secs: Option<u64>,
) -> Result<(), String> {
    if max_requests.is_some() || window_secs.is_some() {
        return Err(format!(
            "{label}: max_requests and window_secs are only for rate_limit"
        ));
    }
    Ok(())
}

fn normalize_methods(methods: &[String]) -> Result<Vec<String>, String> {
    if methods.iter().any(|m| m == "*") {
        if methods.len() != 1 {
            return Err("\"*\" cannot be combined with other methods".into());
        }
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(methods.len());
    for method in methods {
        let upper = method.to_ascii_uppercase();
        if !matches!(
            upper.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        ) {
            return Err(format!("{method} is not a method this proxy accepts"));
        }
        if !out.contains(&upper) {
            out.push(upper);
        }
    }
    Ok(out)
}

fn check_pattern(path: &str) -> Result<String, String> {
    let stars = path.bytes().filter(|b| *b == b'*').count();
    let shape = path == "*" || path.starts_with('/');
    let chars = path
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\'));
    if !shape || path.is_empty() || path.len() > 128 || stars > 8 || !chars {
        return Err("must be \"*\" or start with /, at most 128 characters and 8 stars".into());
    }
    Ok(path.to_string())
}

fn valid_header(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../examples/trust.json");

    #[test]
    fn documented_example_parses() {
        let cfg = TrustConfig::parse(EXAMPLE.as_bytes()).expect("example");
        let vault = cfg.vault("agents").expect("vault");
        let service = vault
            .services
            .iter()
            .find(|s| s.name == "example-api")
            .expect("svc");
        assert_eq!(service.scheme, "https");
        assert_eq!(service.host, "api.example.com");
        assert_eq!(service.permission, Permission::Approval);
        assert_eq!(service.tools.len(), 2);
        assert!(matches!(service.rules[0].action, Action::Block));
        assert!(matches!(
            service.rules[1].action,
            Action::RateLimit {
                max_requests: 30,
                window_secs: 60
            }
        ));
        assert_eq!(
            *service.credential().expect("credential"),
            Credential {
                source: Source::File("example-api.token".into()),
                placement: Placement::Header {
                    name: "authorization".into(),
                    prefix: "Bearer ".into(),
                },
            }
        );
        let placement = |name: &str| {
            let service = vault.services.iter().find(|s| s.name == name).expect(name);
            let credential = service.credential().expect("credential");
            (&credential.source, &credential.placement)
        };
        assert_eq!(
            placement("example-search"),
            (
                &Source::SecretStore("EXAMPLE_SEARCH_KEY".into()),
                &Placement::Query {
                    param: "api_key".into()
                }
            )
        );
        assert_eq!(
            placement("example-bot"),
            (
                &Source::SecretStore("EXAMPLE_BOT_TOKEN".into()),
                &Placement::PathTemplate {
                    before: "/bot".into(),
                    after: String::new(),
                }
            )
        );
        assert_eq!(
            placement("example-reports"),
            (
                &Source::File("example-reports.password".into()),
                &Placement::Basic {
                    user: "reports".into()
                }
            )
        );
        let git = vault
            .services
            .iter()
            .find(|s| s.name == "example-git")
            .expect("templated service");
        assert_eq!(git.host, "git.example.com", "the service's host wins");
        assert_eq!(git.scheme, "https");
        assert_eq!(
            *git.credential().expect("credential"),
            Credential {
                source: Source::SecretStore("EXAMPLE_GIT_TOKEN".into()),
                placement: Placement::Header {
                    name: "private-token".into(),
                    prefix: String::new(),
                },
            }
        );
        let tools: Vec<_> = git.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(tools, ["read", "write", "graphql"]);
        assert_eq!(git.permission, Permission::Approval);
        assert!(
            git.tools
                .iter()
                .all(|t| t.permission == Permission::Approval)
        );
        assert!(cfg.uses_secret_store());
        let app = cfg.oauth_app("example-mail").expect("oauth app");
        assert_eq!(app.client_auth, ClientAuth::Basic);
        assert_eq!(
            app.client_secret,
            Some(Source::SecretStore("EXAMPLE_MAIL_CLIENT_SECRET".into()))
        );
        assert_eq!(
            placement("example-mail"),
            (
                &Source::OAuth("example-mail".into()),
                &Placement::Header {
                    name: "authorization".into(),
                    prefix: "Bearer ".into(),
                }
            )
        );
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].name, "deletes-need-approval");
        assert_eq!(cfg.rules[0].action, Action::Approval);
        assert_eq!(cfg.rules[0].methods, vec!["DELETE".to_string()]);
        assert_eq!(vault.rules.len(), 1);
        assert_eq!(
            vault.rules[0].action,
            Action::RateLimit {
                max_requests: 1000,
                window_secs: 3600
            }
        );
        assert!(
            vault.services.iter().all(|s| s.scrub_patterns),
            "token formats are replaced unless a service turns it off"
        );
    }

    fn with_rules(global: &str, vault: &str) -> Result<TrustConfig, String> {
        let json = format!(
            r#"{{"rules":{global},"vaults":[{{"name":"a","rules":{vault},"services":[{{"name":"s","host":"api.example.com","scheme":"https","credential":{{"header":"authorization","value_file":"tok"}},"permission":"always","rules":[{{"name":"same","path":"*","action":"allow"}}]}}]}}]}}"#
        );
        TrustConfig::parse(json.as_bytes())
    }

    #[test]
    fn rules_are_optional_at_the_top_and_on_a_vault() {
        let cfg = TrustConfig::parse(br#"{"vaults":[{"name":"a"}]}"#).expect("config");
        assert!(cfg.rules.is_empty());
        assert!(cfg.vaults[0].rules.is_empty());
    }

    #[test]
    fn a_name_is_unique_in_its_scope_and_free_in_the_others() {
        let cfg = with_rules(
            r#"[{"name":"same","path":"*","action":"block"}]"#,
            r#"[{"name":"same","methods":["post"],"path":"/v1/*","action":"rate_limit","max_requests":5,"window_secs":60}]"#,
        )
        .expect("one name in three scopes");
        assert_eq!(cfg.rules[0].name, "same");
        assert_eq!(cfg.vaults[0].rules[0].methods, vec!["POST".to_string()]);
        assert_eq!(cfg.vaults[0].services[0].rules[0].name, "same");

        let twice = r#"[{"name":"x","path":"*","action":"block"},{"name":"x","path":"/a","action":"block"}]"#;
        let err = with_rules(twice, "[]").expect_err("twice at the top");
        assert!(
            err.starts_with("rules[1]: rule name x is used twice"),
            "{err}"
        );
        let err = with_rules("[]", twice).expect_err("twice in a vault");
        assert!(
            err.starts_with("vaults[0].rules[1]: rule name x is used twice"),
            "{err}"
        );
    }

    #[test]
    fn each_rule_list_has_its_own_limit() {
        use serde_json::json;

        let rule = |n| json!({"name": format!("rule-{n}"), "path": "*", "action": "block"});
        let rules: Vec<_> = (0..256).map(rule).collect();
        let config = json!({"rules": rules, "vaults": [{
            "name": "a", "rules": rules, "services": [{
                "name": "s", "template": "github", "permission": "always",
                "credential": {"value_file": "tok"}, "rules": rules
            }]
        }]});
        TrustConfig::parse(config.to_string().as_bytes()).expect("256 per list");
        for (scope, path) in [
            ("global", "/rules"),
            ("vault", "/vaults/0/rules"),
            ("service", "/vaults/0/services/0/rules"),
        ] {
            let mut too_many = config.clone();
            too_many
                .pointer_mut(path)
                .and_then(serde_json::Value::as_array_mut)
                .expect("rules array")
                .push(rule(256));
            let err = TrustConfig::parse(too_many.to_string().as_bytes()).expect_err(scope);
            assert!(err.contains(&format!("at most 256 {scope} rules")), "{err}");
        }
    }

    #[test]
    fn allow_is_only_for_a_service_rule() {
        let allow = r#"[{"name":"open","path":"*","action":"allow"}]"#;
        let err = with_rules(allow, "[]").expect_err("global allow");
        assert!(err.starts_with("rules[0].action: allow is only"), "{err}");
        assert!(err.contains("a global rule can block"), "{err}");
        let err = with_rules("[]", allow).expect_err("vault allow");
        assert!(
            err.starts_with("vaults[0].rules[0].action: allow is only"),
            "{err}"
        );
        assert!(err.contains("a vault rule can block"), "{err}");
    }

    #[test]
    fn global_and_vault_rules_get_the_service_rule_checks() {
        let cases = [
            (
                r#"[{"name":"r","path":"*","action":"rate_limit","max_requests":5,"window_secs":5}]"#,
                ".window_secs: must be 60, 3600, or 86400",
            ),
            (
                r#"[{"name":"r","path":"*","action":"rate_limit","window_secs":60}]"#,
                ".max_requests: required",
            ),
            (
                r#"[{"name":"r","path":"*","action":"block","max_requests":5}]"#,
                "only for rate_limit",
            ),
            (r#"[{"name":"r","path":"v1","action":"block"}]"#, ".path:"),
            (
                r#"[{"name":"r","methods":["TRACE"],"path":"*","action":"block"}]"#,
                ".methods:",
            ),
            (r#"[{"name":"../r","path":"*","action":"block"}]"#, ".name:"),
            (r#"[{"name":"r","path":"*","action":"skip"}]"#, ".action:"),
        ];
        for (rules, want) in cases {
            let err = with_rules(rules, "[]").expect_err(rules);
            assert!(err.starts_with("rules[0]"), "{rules}: {err}");
            assert!(err.contains(want), "{rules}: {err}");
            let err = with_rules("[]", rules).expect_err(rules);
            assert!(err.starts_with("vaults[0].rules[0]"), "{rules}: {err}");
            assert!(err.contains(want), "{rules}: {err}");
        }
        let err = with_rules(
            r#"[{"name":"r","path":"*","action":"block","vaults":["a"]}]"#,
            "[]",
        )
        .expect_err("unknown field");
        assert!(err.contains("vaults"), "{err}");
    }

    #[test]
    fn scrub_patterns_is_a_boolean_that_defaults_to_on() {
        let service = |extra: &str| {
            let json = format!(
                r#"{{"vaults":[{{"name":"a","services":[{{"name":"s","host":"api.example.com","scheme":"https","credential":{{"header":"authorization","value_file":"tok"}},"permission":"always"{extra}}}]}}]}}"#
            );
            TrustConfig::parse(json.as_bytes()).map(|cfg| cfg.vaults[0].services[0].scrub_patterns)
        };
        assert_eq!(service(""), Ok(true));
        assert_eq!(service(r#","scrub_patterns":true"#), Ok(true));
        assert_eq!(service(r#","scrub_patterns":false"#), Ok(false));
        assert!(service(r#","scrub_patterns":"no""#).is_err());
        assert!(service(r#","scrub":false"#).is_err());
    }

    #[test]
    fn canaries_take_no_credentials_and_bind_the_action_to_the_service() {
        let parse = |action: &str, extra: &str| {
            let json = format!(
                r#"{{"vaults":[{{"name":"lab","services":[{{
                "name":"up","template":"github","permission":"always","canary":{action}{extra}
            }}]}}]}}"#
            );
            TrustConfig::parse(json.as_bytes())
        };
        let alert = parse(r#""alert""#, "").expect("alert");
        let kill = parse(r#""kill""#, "").expect("kill");
        assert_ne!(
            alert.vaults[0].services[0].basis,
            kill.vaults[0].services[0].basis
        );
        assert!(!alert.uses_secret_store());
        for action in ["null", "false", r#""private-value""#] {
            assert!(
                !parse(action, "")
                    .expect_err("bad action")
                    .contains("private-value")
            );
        }
        for source in ["value_file", "secret", "oauth"] {
            let extra = format!(r#", "credential":{{"{source}":"private-value"}}"#);
            assert!(
                !parse(r#""alert""#, &extra)
                    .expect_err("real source")
                    .contains("private-value")
            );
        }
    }

    fn one_credential(credential: &str) -> Result<Credential, String> {
        let json = format!(
            r#"{{"vaults":[{{"name":"a","services":[{{"name":"s","host":"api.example.com","scheme":"https","credential":{credential},"permission":"always"}}]}}]}}"#
        );
        TrustConfig::parse(json.as_bytes()).map(|cfg| {
            cfg.vaults[0].services[0]
                .credential()
                .expect("credential")
                .clone()
        })
    }

    #[test]
    fn a_header_credential_from_a_file_needs_no_secret_store() {
        let cfg = TrustConfig::parse(br#"{"vaults":[{"name":"a","services":[{"name":"s","host":"api.example.com","scheme":"https","credential":{"header":"x-api-key","value_file":"tok"},"permission":"always"}]}]}"#).expect("config");
        assert!(!cfg.uses_secret_store());
        let credential = cfg.vaults[0].services[0].credential().expect("credential");
        assert_eq!(
            credential.placement,
            Placement::Header {
                name: "x-api-key".into(),
                prefix: String::new()
            }
        );
        assert_eq!(credential.header(), Some("x-api-key"));
        assert_eq!(credential.source_kind(), "file");
    }

    #[test]
    fn each_placement_parses_and_says_which_header_it_sets() {
        let query = one_credential(r#"{"placement":"query","param":"api_key","secret":"KEY"}"#)
            .expect("query");
        assert_eq!(query.header(), None);
        assert_eq!(query.source_kind(), "secret_store");
        let path = one_credential(
            r#"{"placement":"path_template","template":"/keys/{value}/v1","value_file":"tok"}"#,
        )
        .expect("path");
        assert_eq!(
            path.placement,
            Placement::PathTemplate {
                before: "/keys/".into(),
                after: "/v1".into()
            }
        );
        assert_eq!(path.header(), None);
        let basic = one_credential(r#"{"placement":"basic","user":"","secret":"PASSWORD"}"#)
            .expect("basic with an empty user");
        assert_eq!(basic.header(), Some("authorization"));
        let header =
            one_credential(r#"{"placement":"header","header":"authorization","secret":"TOKEN"}"#)
                .expect("header");
        assert_eq!(header.header(), Some("authorization"));
    }

    #[test]
    fn credential_fields_are_checked_when_the_config_loads() {
        let cases = [
            (
                r#"{"header":"authorization"}"#,
                "exactly one of value_file, secret, or oauth",
            ),
            (
                r#"{"header":"authorization","value_file":"tok","secret":"TOKEN"}"#,
                "exactly one of value_file, secret, or oauth",
            ),
            (
                r#"{"header":"authorization","secret":"not-a-name"}"#,
                ".secret:",
            ),
            (
                r#"{"header":"authorization","secret":"1TOKEN"}"#,
                ".secret:",
            ),
            (
                r#"{"placement":"cookie","value_file":"tok"}"#,
                ".placement:",
            ),
            (r#"{"value_file":"tok"}"#, ".header: required"),
            (
                r#"{"placement":"query","value_file":"tok"}"#,
                ".param: required",
            ),
            (
                r#"{"placement":"query","param":"a b","value_file":"tok"}"#,
                ".param:",
            ),
            (
                r#"{"placement":"query","param":"a&b","value_file":"tok"}"#,
                ".param:",
            ),
            (
                r#"{"placement":"query","param":"k","header":"authorization","value_file":"tok"}"#,
                ".header: not used with placement query",
            ),
            (
                r#"{"header":"authorization","param":"k","value_file":"tok"}"#,
                ".param: not used with placement header",
            ),
            (
                r#"{"placement":"basic","user":"a","prefix":"Basic ","value_file":"tok"}"#,
                ".prefix: not used with placement basic",
            ),
            (
                r#"{"placement":"path_template","value_file":"tok"}"#,
                ".template: required",
            ),
            (
                r#"{"placement":"path_template","template":"/bot","value_file":"tok"}"#,
                ".template:",
            ),
            (
                r#"{"placement":"path_template","template":"bot{value}","value_file":"tok"}"#,
                ".template:",
            ),
            (
                r#"{"placement":"path_template","template":"/a{value}/{value}","value_file":"tok"}"#,
                ".template:",
            ),
            (
                r#"{"placement":"path_template","template":"/bot{value}?x=1","value_file":"tok"}"#,
                ".template:",
            ),
            (
                r#"{"placement":"path_template","template":"/b%2e{value}","value_file":"tok"}"#,
                ".template:",
            ),
            (
                r#"{"placement":"path_template","template":"/bot{value}/","value_file":"tok"}"#,
                "end with /",
            ),
            (
                r#"{"placement":"path_template","template":"/a//{value}","value_file":"tok"}"#,
                "end with /",
            ),
            (
                r#"{"placement":"path_template","template":"/../{value}","value_file":"tok"}"#,
                ". or ..",
            ),
            (
                r#"{"placement":"basic","value_file":"tok"}"#,
                ".user: required",
            ),
            (
                r#"{"placement":"basic","user":"a:b","value_file":"tok"}"#,
                ".user:",
            ),
        ];
        for (credential, want) in cases {
            let err = one_credential(credential).expect_err(credential);
            assert!(err.contains(want), "{credential}: {err}");
            assert!(
                err.contains("services[0].credential"),
                "{credential}: {err}"
            );
        }
        let err =
            one_credential(r#"{"placement":"basic","user":"a","token":"x","value_file":"tok"}"#)
                .expect_err("unknown field");
        assert!(err.contains("token"), "{err}");
    }

    fn with_app(app: &str, credential: &str) -> Result<TrustConfig, String> {
        let json = format!(
            r#"{{"oauth_apps":[{app}],"vaults":[{{"name":"a","services":[{{"name":"s","host":"api.example.com","scheme":"https","credential":{credential},"permission":"always"}}]}}]}}"#
        );
        TrustConfig::parse(json.as_bytes())
    }

    const APP: &str = r#"{"name":"mail","api_hosts":["api.example.com"],"authorize_url":"https://auth.example.com/authorize","token_url":"https://auth.example.com/token","client_id":"boopie"}"#;
    const BEARER: &str = r#"{"header":"authorization","prefix":"Bearer ","oauth":"mail"}"#;

    #[test]
    fn oauth_apps_parse_with_their_defaults() {
        let cfg = with_app(APP, BEARER).expect("public client");
        let app = cfg.oauth_app("mail").expect("app");
        assert_eq!(app.client_auth, ClientAuth::Public);
        assert_eq!(app.client_secret, None);
        assert!(app.scopes.is_empty());
        assert_eq!(
            cfg.vaults[0].services[0]
                .credential()
                .expect("credential")
                .source,
            Source::OAuth("mail".into())
        );
        assert_eq!(
            cfg.vaults[0].services[0]
                .credential()
                .expect("credential")
                .source_kind(),
            "oauth"
        );
        assert!(!cfg.uses_secret_store());

        let cfg = with_app(
            r#"{"name":"mail","api_hosts":["api.example.com"],"authorize_url":"https://auth.example.com/authorize","token_url":"http://127.0.0.1:8080/token","client_id":"boopie","client_secret":{"secret":"MAIL_CLIENT_SECRET"},"scopes":["mail.read","offline_access","mail.read"],"authorize_params":{"prompt":"consent","access_type":"offline"}}"#,
            BEARER,
        )
        .expect("confidential client");
        let app = cfg.oauth_app("mail").expect("app");
        assert_eq!(app.client_auth, ClientAuth::Basic);
        assert_eq!(
            app.client_secret,
            Some(Source::SecretStore("MAIL_CLIENT_SECRET".into()))
        );
        assert_eq!(app.scopes, ["mail.read", "offline_access"]);
        assert_eq!(
            app.authorize_params,
            [
                ("access_type".to_string(), "offline".to_string()),
                ("prompt".to_string(), "consent".to_string())
            ]
        );
        assert_eq!(app.token_url, "http://127.0.0.1:8080/token");
        assert!(
            cfg.uses_secret_store(),
            "a client secret in the secret store needs the store"
        );

        let cfg = with_app(
            r#"{"name":"mail","api_hosts":["api.example.com"],"authorize_url":"https://auth.example.com/authorize","token_url":"https://auth.example.com/token","client_id":"boopie","client_secret":{"value_file":"mail.client-secret"},"client_auth":"post"}"#,
            r#"{"placement":"basic","user":"mail","oauth":"mail"}"#,
        )
        .expect("post client");
        assert_eq!(cfg.oauth_apps[0].client_auth, ClientAuth::Post);
        assert_eq!(
            cfg.oauth_apps[0].client_secret,
            Some(Source::File("mail.client-secret".into()))
        );
    }

    #[test]
    fn oauth_requires_secure_transport_and_never_uses_the_url_even_with_templates() {
        let service = |host: &str, scheme: &str, template: &str, credential: &str| {
            let mut service = serde_json::json!({"name":"s", "permission":"always", "host":host,
                "credential":serde_json::from_str::<serde_json::Value>(credential).expect("credential")});
            if !scheme.is_empty() {
                service["scheme"] = scheme.into();
            }
            if !template.is_empty() {
                service["template"] = template.into();
            }
            let config = format!(
                r#"{{"oauth_apps":[{}],"vaults":[{{"name":"a","services":[{service}]}}]}}"#,
                APP.replace("api.example.com", host)
            );
            TrustConfig::parse(config.as_bytes())
        };
        for host in [
            "127.0.0.1",
            "127.0.0.2:8080",
            "localhost:8080",
            "[::1]",
            "[::1]:8080",
        ] {
            service(host, "http", "", BEARER).expect("loopback");
        }
        for host in [
            "api.example.com",
            "localhost.example.com:8080",
            "127.0.0.1.example.com",
        ] {
            for template in ["", "github"] {
                let err = service(host, "http", template, BEARER).expect_err("public http");
                assert!(err.contains("OAuth requires https"), "{err}");
            }
        }
        for host in ["[::1]x", "[::1]:8080:9", "[::2]", "[::1]:0"] {
            assert!(canonical_host(host).is_err());
        }
        for credential in [
            r#"{"placement":"query","param":"access_token","oauth":"mail"}"#,
            r#"{"placement":"path_template","template":"/bot{value}","oauth":"mail"}"#,
        ] {
            for template in ["", "github"] {
                let err = service("api.example.com", "https", template, credential)
                    .expect_err("URL placement");
                assert!(err.contains("header or basic"), "{err}");
            }
        }
        for header in [
            "host",
            "x-forwarded-host",
            "x-original-url",
            "proxy-authorization",
        ] {
            let credential = BEARER.replace("authorization", header);
            let err = with_app(APP, &credential).expect_err("proxy-controlled header");
            assert!(err.contains("proxy-controlled"), "{err}");
        }
        let source = r#"{"oauth":"mail"}"#;
        let err = service("api.example.com", "", "telegram", source)
            .expect_err("inherited path template");
        assert!(err.contains("header or basic"), "{err}");
        service("api.example.com", "", "github", source).expect("inherited HTTPS and header");
        service(
            "api.example.com",
            "http",
            "",
            r#"{"placement":"query","param":"key","value_file":"token"}"#,
        )
        .expect("static credentials unchanged");
    }

    #[test]
    fn oauth_app_fields_are_checked_when_the_config_loads() {
        let app = |field: &str| {
            format!(
                r#"{{"name":"mail","api_hosts":["api.example.com"],"authorize_url":"https://auth.example.com/authorize","token_url":"https://auth.example.com/token","client_id":"boopie"{field}}}"#
            )
        };
        assert!(
            with_app(&APP.replace("api.example.com", "other.example.com"), BEARER)
                .expect_err("unlisted service host")
                .contains("api_hosts")
        );
        assert!(
            with_app(
                &APP.replace(r#""api_hosts":["api.example.com"],"#, ""),
                BEARER
            )
            .is_err()
        );
        let cases = [
            (
                APP.replace(
                    "https://auth.example.com/authorize",
                    "http://127.0.0.1/authorize",
                ),
                "authorize_url",
            ),
            (app(r#", "issuer":"https://auth.example.com/?x""#), "issuer"),
            (
                app(r#", "revocation_url":"http://127.0.0.1/revoke""#),
                "revocation_url",
            ),
            (
                app(r#", "client_secret":{"value_file":"seal_key"}"#),
                "client_secret.value_file",
            ),
            (APP.replace("api.example.com", "*.example.com"), "api_hosts"),
            (
                APP.replace(
                    "https://auth.example.com/token",
                    "http://auth.example.com/token",
                ),
                "token_url",
            ),
            (
                APP.replace(
                    "https://auth.example.com/authorize",
                    "https://auth.example.com/authorize?x=1",
                ),
                "authorize_url",
            ),
            (
                APP.replace(
                    "https://auth.example.com/authorize",
                    "https://user@auth.example.com/authorize",
                ),
                "authorize_url",
            ),
            (
                APP.replace(
                    "https://auth.example.com/token",
                    "https://auth.example.com/token#f",
                ),
                "token_url",
            ),
            (
                APP.replace(
                    "https://auth.example.com/token",
                    "ftp://auth.example.com/token",
                ),
                "token_url",
            ),
            (APP.replace("\"boopie\"", "\"has space\""), "client_id"),
            (APP.replace("\"mail\"", "\"../mail\""), ".name"),
            (
                app(r#","client_auth":"post""#),
                "only used with a client_secret",
            ),
            (
                app(r#","client_secret":{"value_file":"s"},"client_auth":"jwt""#),
                "basic or post",
            ),
            (
                app(r#","client_secret":{"value_file":"s","secret":"S"}"#),
                "client_secret: set exactly one",
            ),
            (
                app(r#","client_secret":{"value_file":"../s"}"#),
                "client_secret.value_file",
            ),
            (
                app(r#","client_secret":{"secret":"not-a-name"}"#),
                "client_secret.secret",
            ),
            (app(r#","client_secret":{"value":"inline"}"#), "value"),
            (app(r#","scopes":["has space"]"#), "scopes"),
            (app(r#","scopes":["quote\""]"#), "scopes"),
            (
                app(r#","authorize_params":{"state":"mine"}"#),
                "boopie sets this parameter itself",
            ),
            (
                app(r#","authorize_params":{"redirect_uri":"https://evil.example"}"#),
                "boopie sets this parameter itself",
            ),
            (
                app(r#","authorize_params":{"a b":"c"}"#),
                "authorize_params",
            ),
            (
                app(r#","authorize_params":{"prompt":""}"#),
                "authorize_params.prompt",
            ),
            (app(r#","refresh_token":"no""#), "refresh_token"),
        ];
        for (app, want) in &cases {
            let err = with_app(app, BEARER).expect_err(app);
            assert!(err.contains(want), "{app}: {err}");
            assert!(
                err.contains("oauth_apps[0]") || err.contains("unknown field"),
                "{app}: {err}"
            );
        }

        let err = with_app(APP, r#"{"header":"authorization","oauth":"other"}"#)
            .expect_err("unknown app");
        assert!(err.contains("no OAuth app is named other"), "{err}");
        let err = with_app(
            APP,
            r#"{"header":"authorization","oauth":"mail","secret":"TOKEN"}"#,
        )
        .expect_err("two sources");
        assert!(
            err.contains("exactly one of value_file, secret, or oauth"),
            "{err}"
        );
        let err = with_app(&format!("{APP},{APP}"), BEARER).expect_err("twice");
        assert!(err.contains("used twice"), "{err}");
    }

    #[test]
    fn rejects_unknown_fields_paths_and_duplicate_hosts() {
        let err = TrustConfig::parse(br#"{"vaults":[{"name":"a","services":[{"name":"s","host":"api.example.com","scheme":"https","credential":{"header":"authorization","prefix":"Bearer ","value_file":"../x"},"permission":"always"}]}]}"#).expect_err("bad config");
        assert!(err.contains("value_file"), "{err}");
        for name in ["seal_key", "tok.sealed", "break_glass_seed"] {
            let json = format!(
                r#"{{"vaults":[{{"name":"a","services":[{{"name":"s","host":"api.example.com","scheme":"https","credential":{{"header":"authorization","value_file":"{name}"}},"permission":"always"}}]}}]}}"#
            );
            let err = TrustConfig::parse(json.as_bytes()).expect_err(name);
            assert!(err.contains("value_file"), "{name}: {err}");
        }

        let err = TrustConfig::parse(br#"{"vaults":[{"name":"a","password":"no"}]}"#)
            .expect_err("bad config");
        assert!(err.contains("password") || err.contains("unknown"), "{err}");

        let err = TrustConfig::parse(br#"{"vaults":[{"name":"a","services":[
            {"name":"s","host":"API.example.com","scheme":"https","credential":{"header":"authorization","value_file":"tok"},"permission":"always"},
            {"name":"t","host":"api.example.com","scheme":"http","credential":{"header":"authorization","value_file":"tok"},"permission":"always"}
        ]}]}"#).expect_err("bad config");
        assert!(err.contains("lowercase") || err.contains("twice"), "{err}");
    }

    #[test]
    fn host_canonical_form_drops_port_80_only() {
        assert_eq!(
            canonical_host("api.example.com:80").expect("host"),
            "api.example.com"
        );
        assert_eq!(
            canonical_host("api.example.com:443").expect("host"),
            "api.example.com:443"
        );
        assert_eq!(canonical_host("127.0.0.1:9").expect("host"), "127.0.0.1:9");
        assert!(canonical_host("https://api.example.com").is_err());
        assert!(canonical_host("API.example.com").is_err());
    }

    #[test]
    fn path_glob_is_linear_and_star_crosses_slashes() {
        assert!(path_matches("*", "/a/b"));
        assert!(path_matches("/v1/*", "/v1/items"));
        assert!(path_matches("/v1/*", "/v1/a/b"));
        assert!(!path_matches("/v1/*", "/v2/items"));
        assert!(path_matches("/v1/items", "/v1/items"));
        assert!(!path_matches("/v1/items", "/v1/item"));
        assert!(path_matches("/admin/*", "/admin/users"));
    }
}
