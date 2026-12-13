//! Trust-model configuration: vaults, services, tools, and rules.
//!
//! A vault is a box of services. A service is one upstream host and one
//! credential file. Permissions are `always`, `approval`, or `never`. Rules
//! on a service are the stricter overlay: block, approval, allow, and a
//! per-vault rate limit. Nothing here is a credential value; each service
//! names a file in the credentials directory.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::secrets::valid_name;

/// How a session may use a service or tool when no stricter rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Always,
    Approval,
    Never,
}

impl Permission {
    /// Never is stricter than approval, which is stricter than always.
    pub fn stricter(self, other: Self) -> Self {
        use Permission::{Always, Approval, Never};
        match (self, other) {
            (Never, _) | (_, Never) => Never,
            (Approval, _) | (_, Approval) => Approval,
            (Always, Always) => Always,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Always => "Always allow",
            Self::Approval => "Needs approval",
            Self::Never => "Never",
        }
    }
}

/// What a matching rule does. Several rules may match; see `policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Block,
    Approval,
    Allow,
    RateLimit { max_requests: u64, window_secs: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    pub methods: Vec<String>,
    pub path: String,
    pub permission: Permission,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub methods: Vec<String>,
    pub path: String,
    pub action: Action,
}

/// Where the credential is attached. The value is read from `value_file`
/// at request time and is not kept in this struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub header: String,
    pub prefix: String,
    pub value_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub host: String,
    pub scheme: String,
    pub credential: Credential,
    pub permission: Permission,
    pub tools: Vec<Tool>,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vault {
    pub name: String,
    pub services: Vec<Service>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustConfig {
    pub vaults: Vec<Vault>,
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
}

/// `host[:port]`, lowercased, with `:80` removed. `127.0.0.1` is a hostname
/// of four numeric labels so tests can point at a local upstream.
pub fn canonical_host(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 253 || !raw.is_ascii() {
        return Err("host must be a lowercase hostname, with an optional :port".into());
    }
    if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("host must be lowercase".into());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err("host must be a lowercase hostname, with an optional :port".into());
    }
    let (name, port) = if let Some((name, port)) = raw.rsplit_once(':') {
        if name.is_empty() || name.contains(':') || port.is_empty() {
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
        (name, if port_n == 80 { None } else { Some(port_n) })
    } else {
        (raw, None)
    };
    if !valid_hostname(name) {
        return Err("host must be a lowercase hostname, with an optional :port".into());
    }
    Ok(match port {
        Some(p) => format!("{name}:{p}"),
        None => name.to_string(),
    })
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
    vaults: Vec<RawVault>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVault {
    name: String,
    #[serde(default)]
    services: Vec<RawService>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    name: String,
    host: String,
    scheme: String,
    credential: RawCredential,
    permission: Permission,
    #[serde(default)]
    tools: Vec<RawTool>,
    #[serde(default)]
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential {
    header: String,
    #[serde(default)]
    prefix: String,
    value_file: String,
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
    #[serde(default)]
    max_requests: Option<u64>,
    #[serde(default)]
    window_secs: Option<u64>,
}

impl RawConfig {
    fn into_config(self) -> Result<TrustConfig, String> {
        let mut names = HashSet::new();
        let mut vaults = Vec::with_capacity(self.vaults.len());
        for (i, vault) in self.vaults.into_iter().enumerate() {
            let label = format!("vaults[{i}]");
            if !names.insert(vault.name.clone()) {
                return Err(format!("{label}: vault name {} is used twice", vault.name));
            }
            vaults.push(vault.into_vault(&label)?);
        }
        Ok(TrustConfig { vaults })
    }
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
            let service = service.into_service(&slabel)?;
            if !hosts.insert(service.host.clone()) {
                return Err(format!(
                    "{slabel}: host {} is used twice in this vault",
                    service.host
                ));
            }
            services.push(service);
        }
        Ok(Vault {
            name: self.name,
            services,
        })
    }
}

impl RawService {
    fn into_service(self, label: &str) -> Result<Service, String> {
        if !valid_name(&self.name) {
            return Err(format!(
                "{label}.name: must be 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
            ));
        }
        let scheme = self.scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(format!("{label}.scheme: must be http or https"));
        }
        let host = canonical_host(&self.host).map_err(|e| format!("{label}.host: {e}"))?;
        let credential = self
            .credential
            .into_credential(&format!("{label}.credential"))?;
        let mut tool_names = HashSet::new();
        let mut tools = Vec::with_capacity(self.tools.len());
        for (i, tool) in self.tools.into_iter().enumerate() {
            let tlabel = format!("{label}.tools[{i}]");
            if !tool_names.insert(tool.name.clone()) {
                return Err(format!("{tlabel}: tool name {} is used twice", tool.name));
            }
            tools.push(tool.into_tool(&tlabel)?);
        }
        let mut rule_names = HashSet::new();
        let mut rules = Vec::with_capacity(self.rules.len());
        for (i, rule) in self.rules.into_iter().enumerate() {
            let rlabel = format!("{label}.rules[{i}]");
            if !rule_names.insert(rule.name.clone()) {
                return Err(format!("{rlabel}: rule name {} is used twice", rule.name));
            }
            rules.push(rule.into_rule(&rlabel)?);
        }
        Ok(Service {
            name: self.name,
            host,
            scheme,
            credential,
            permission: self.permission,
            tools,
            rules,
        })
    }
}

impl RawCredential {
    fn into_credential(self, label: &str) -> Result<Credential, String> {
        if !valid_header(&self.header) {
            return Err(format!(
                "{label}.header: must be 1-64 lowercase letters, digits, or -"
            ));
        }
        if self.prefix.len() > 64 || !self.prefix.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(format!(
                "{label}.prefix: must be at most 64 visible ASCII characters"
            ));
        }
        if !valid_name(&self.value_file) {
            return Err(format!(
                "{label}.value_file: must be a file name, not a path"
            ));
        }
        Ok(Credential {
            header: self.header,
            prefix: self.prefix,
            value_file: self.value_file,
        })
    }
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
        Ok(Rule {
            name: self.name,
            methods,
            path,
            action,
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
    }

    #[test]
    fn rejects_unknown_fields_paths_and_duplicate_hosts() {
        let err = TrustConfig::parse(br#"{"vaults":[{"name":"a","services":[{"name":"s","host":"api.example.com","scheme":"https","credential":{"header":"authorization","prefix":"Bearer ","value_file":"../x"},"permission":"always"}]}]}"#).expect_err("bad config");
        assert!(err.contains("value_file"), "{err}");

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
