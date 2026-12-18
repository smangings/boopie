//! Fixed HTTPS origins. Never propagate transport or provider diagnostics:
//! even a parsing error may include the input, request URL or bearer token.
use reqwest::{Client, StatusCode, Url, header::HeaderValue};

use super::*;
use crate::secrets::valid_name;

#[cfg(test)]
mod tests;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Field {
    item: String,
    field: String,
}

pub(super) enum Target {
    Connect {
        vault: String,
        fields: HashMap<String, Field>,
    },
    Kv {
        mount: String,
        path: String,
    },
    Shared {
        project: String,
        environment: String,
        folder: String,
    },
}

pub(super) fn origin(text: &str) -> Result<Url, String> {
    let host = text.strip_prefix("https://").ok_or(INVALID)?;
    if host.is_empty()
        || host.len() > 512
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        || host.ends_with(':')
    {
        return Err(INVALID.into());
    }
    let url = Url::parse(text).map_err(|_| INVALID)?;
    if !url.has_host() || url.port() == Some(0) {
        return Err(INVALID.into());
    }
    Ok(url)
}

fn path_ok(path: &str) -> bool {
    path.len() <= 512 && path.split('/').all(valid_name)
}

pub(super) fn bind(text: &str, token: Secret, target: Target) -> Result<Source, String> {
    let origin = origin(text)?;
    let valid = match &target {
        Target::Connect { vault, fields } => {
            valid_name(vault)
                && !fields.is_empty()
                && fields.iter().all(|(name, f)| {
                    valid_env_name(name) && valid_name(&f.item) && valid_name(&f.field)
                })
        }
        Target::Kv { mount, path } => path_ok(mount) && path_ok(path),
        Target::Shared {
            project,
            environment,
            folder,
        } => {
            valid_name(project)
                && valid_name(environment)
                && (folder == "/" || folder.strip_prefix('/').is_some_and(path_ok))
        }
    };
    if !valid {
        return Err(INVALID.into());
    }
    let client = client(true, TIMEOUT)?;
    Ok(Arc::new(Remote {
        origin,
        client,
        target,
        token,
    }))
}

fn client(https_only: bool, timeout: Duration) -> Result<Client, String> {
    Client::builder()
        .https_only(https_only)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(timeout)
        .build()
        .map_err(|_| "cannot initialize secret-store client".into())
}

struct Remote {
    origin: Url,
    client: Client,
    target: Target,
    token: Secret,
}

impl SecretSource for Remote {
    fn supports(&self, name: &str) -> bool {
        valid_env_name(name)
            && match &self.target {
                Target::Connect { fields, .. } => fields.contains_key(name),
                _ => true,
            }
    }

    fn fetch<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Secret, String>> + Send + 'a>> {
        Box::pin(async move { self.read(name).await.map_err(|_| UNAVAILABLE.into()) })
    }
}

impl Remote {
    async fn read(&self, name: &str) -> Result<Secret, ()> {
        if !self.supports(name) {
            return Err(());
        }
        let mut url = self.origin.clone();
        match &self.target {
            Target::Connect { vault, fields } => {
                let field = fields.get(name).ok_or(())?;
                url.path_segments_mut().map_err(|_| ())?.extend([
                    "v1",
                    "vaults",
                    vault,
                    "items",
                    &field.item,
                ]);
            }
            Target::Kv { mount, path } => {
                url.path_segments_mut()
                    .map_err(|_| ())?
                    .push("v1")
                    .extend(mount.split('/'))
                    .push("data")
                    .extend(path.split('/'));
            }
            Target::Shared {
                project,
                environment,
                folder,
            } => {
                url.path_segments_mut()
                    .map_err(|_| ())?
                    .extend(["api", "v4", "secrets", name]);
                url.query_pairs_mut().extend_pairs([
                    ("projectId", project.as_str()),
                    ("environment", environment),
                    ("secretPath", folder),
                    ("type", "shared"),
                    ("includeImports", "false"),
                    ("expandSecretReferences", "false"),
                ]);
            }
        }
        let request = self.client.get(url);
        let request = if matches!(self.target, Target::Kv { .. }) {
            let mut header = HeaderValue::from_str(&self.token).map_err(|_| ())?;
            header.set_sensitive(true);
            request.header("X-Vault-Token", header)
        } else {
            request.bearer_auth(self.token.as_str())
        };
        let mut response = request.send().await.map_err(|_| ())?;
        if response.status() != StatusCode::OK
            || response
                .content_length()
                .is_some_and(|n| n > MAX_OUTPUT as u64)
        {
            return Err(());
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_OUTPUT));
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if bytes.len() + chunk.len() > MAX_OUTPUT {
                return Err(());
            }
            bytes.extend_from_slice(&chunk);
        }
        let value = self.target.extract(&bytes, name)?;
        if !acceptable(&value) || value.contains(self.token.as_str()) {
            return Err(());
        }
        Ok(value)
    }
}

type Map<'a> = HashMap<String, &'a RawValue>;

fn member<'a>(map: &Map<'a>, key: &str) -> Result<&'a RawValue, ()> {
    map.get(key).copied().ok_or(())
}

fn nested<'a>(map: &Map<'a>, key: &str) -> Result<Map<'a>, ()> {
    object(member(map, key)?.get().as_bytes())
}

fn matches(map: &Map<'_>, key: &str, expected: &str) -> Result<(), ()> {
    (string(member(map, key)?)?.as_str() == expected)
        .then_some(())
        .ok_or(())
}

impl Target {
    fn extract(&self, bytes: &[u8], name: &str) -> Result<Secret, ()> {
        let root = object(bytes)?;
        match self {
            Self::Kv { .. } => {
                let values = nested(&nested(&root, "data")?, "data")?;
                string(member(&values, name)?)
            }
            Self::Connect { vault, fields } => {
                let field = fields.get(name).ok_or(())?;
                matches(&root, "id", &field.item)?;
                matches(&nested(&root, "vault")?, "id", vault)?;
                let rows: Vec<Object> =
                    serde_json::from_str(member(&root, "fields")?.get()).map_err(|_| ())?;
                let mut found = None;
                for Object(row) in rows {
                    if *string(member(&row, "id")?)? == field.field {
                        if found.is_some() {
                            return Err(());
                        }
                        found = Some(member(&row, "value")?);
                    }
                }
                string(found.ok_or(())?)
            }
            Self::Shared {
                project,
                environment,
                folder,
            } => {
                // A service token can override the requested path. Require the
                // response to attest the exact shared, visible secret as well.
                let secret = nested(&root, "secret")?;
                matches(&secret, "workspace", project)?;
                matches(&secret, "environment", environment)?;
                matches(&secret, "secretPath", folder)?;
                matches(&secret, "type", "shared")?;
                matches(&secret, "secretKey", name)?;
                if member(&secret, "secretValueHidden")?.get() != "false" {
                    return Err(());
                }
                string(member(&secret, "secretValue")?)
            }
        }
    }
}
