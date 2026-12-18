//! Interactive session presets refer to resolved services, never credentials
//! or stored grants (whose policy fingerprints must be supplied by us).

use super::{Deserialize, HashSet, Permission, Serialize, Service, valid_name};
use serde::Deserializer;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::console) struct SessionTemplate {
    pub name: String,
    pub services: Vec<String>,
    pub hours: u64,
    #[serde(default, deserialize_with = "objects")]
    pub grants: Vec<TemplateGrant>,
}

impl SessionTemplate {
    pub fn has_standing_allow(&self) -> bool {
        self.grants
            .iter()
            .any(|g| g.permission == Permission::Always)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::console) struct TemplateGrant {
    pub service: String,
    // Omission means the whole service. Don't silently widen a null tool.
    #[serde(
        default,
        deserialize_with = "tool_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub tool: Option<String>,
    #[serde(deserialize_with = "permission")]
    pub permission: Permission,
}

// A JSON enum can otherwise also be encoded as an object.
fn permission<'de, D: Deserializer<'de>>(input: D) -> Result<Permission, D::Error> {
    use serde::de::IntoDeserializer;
    Permission::deserialize(String::deserialize(input)?.into_deserializer())
}

fn tool_name<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

/// Reject positional structs and keep untrusted keys and values out of
/// diagnostics (reload errors also reach the audit log).
pub(super) fn objects<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    input: D,
) -> Result<Vec<T>, D::Error> {
    struct Named<T>(T);
    impl<'de, T: Deserialize<'de>> Deserialize<'de> for Named<T> {
        fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
            super::object(input).map(Self)
        }
    }
    Vec::<Named<T>>::deserialize(input)
        .map(|items| items.into_iter().map(|item| item.0).collect())
        .map_err(|_| serde::de::Error::custom("invalid session_templates: check fields and types"))
}

pub(super) fn validate(
    templates: &[SessionTemplate],
    services: &[Service],
    vault: &str,
) -> Result<(), String> {
    let mut names = HashSet::new();
    for (i, t) in templates.iter().enumerate() {
        let at = format!("{vault}.session_templates[{i}]");
        if !valid_name(&t.name) || !names.insert(&t.name) {
            return Err(format!("{at}: invalid or repeated name"));
        }
        if !(1..=super::super::sessions::MAX_HOURS).contains(&t.hours) {
            return Err(format!("{at}: hours must be 1 to 2160"));
        }
        if !(1..=32).contains(&t.services.len()) || t.grants.len() > 64 {
            return Err(format!("{at}: need 1 to 32 services and at most 64 grants"));
        }
        let mut listed = std::collections::HashMap::new();
        for name in &t.services {
            let Some(service) = services.iter().find(|s| s.name == *name) else {
                return Err(format!("{at}: unknown service"));
            };
            if listed.insert(name, service).is_some() {
                return Err(format!("{at}: repeated service"));
            }
        }
        let mut targets = HashSet::new();
        for (j, grant) in t.grants.iter().enumerate() {
            let Some(service) = listed.get(&grant.service) else {
                return Err(format!("{at}.grants[{j}]: service not listed"));
            };
            if grant
                .tool
                .as_ref()
                .is_some_and(|name| !service.tools.iter().any(|t| t.name == *name))
            {
                return Err(format!("{at}.grants[{j}]: unknown tool"));
            }
            if !targets.insert((&grant.service, &grant.tool)) {
                return Err(format!("{at}.grants[{j}]: repeated target"));
            }
        }
    }
    Ok(())
}
