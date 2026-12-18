//! The broker selects a reader from a trusted grant, never from the request.
//! The console can use only the default. No reader can list or write for a client.
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use crate::bws::BwsSource;
use crate::identities::{valid_env_name, valid_scope};
use crate::safe_file::{self, ReadFile};
use crate::secrets::Entries;

mod local;
mod remote;
#[cfg(test)]
mod tests;

pub(crate) const MAX_SCOPES: usize = 64;
pub(crate) const MAX_OUTPUT: usize = 1024 * 1024;
pub(crate) const TIMEOUT: Duration = Duration::from_secs(20);
const CONFIG: &str = "BOOPIE_SECRET_STORES_FILE";
const INVALID: &str = "invalid secret-store configuration";
const UNAVAILABLE: &str = "secret store: credential unavailable";
type Secret = Zeroizing<String>;
type Source = Arc<dyn SecretSource>;
type Bytes = Zeroizing<Vec<u8>>;

pub trait SecretSource: Send + Sync {
    /// Check static mappings without touching a provider or reading a value.
    fn supports(&self, name: &str) -> bool {
        valid_env_name(name)
    }

    fn fetch<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Secret, String>> + Send + 'a>>;
}

pub fn acceptable(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.as_bytes().contains(&0)
}

#[derive(Default)]
pub struct SecretSources {
    pub default: Option<Source>,
    pub named: HashMap<String, Source>,
}

impl SecretSources {
    pub(crate) fn resolve(&self, scope: Option<&str>) -> Result<&dyn SecretSource, String> {
        match scope {
            Some(alias) => self
                .named
                .get(alias)
                .map(Arc::as_ref)
                .ok_or_else(|| "unknown secret scope".into()),
            None => self
                .default
                .as_deref()
                .ok_or_else(|| "unscoped grant requires a default secret store".into()),
        }
    }
}

pub fn broker(creds: &Path) -> Result<SecretSources, String> {
    match configured()? {
        Some(config) => config.bind(creds),
        None => BwsSource::scoped_from_env(BwsSource::read_token(&creds.join("bws_token"))?),
    }
}

#[cfg(test)]
pub(crate) fn console_fixture(creds: &Path, path: &Path) -> Result<Source, String> {
    Config::load(path)?.default_reader(creds)
}

pub fn console(creds: &Path) -> Result<Source, String> {
    match configured()? {
        Some(config) => config.default_reader(creds),
        None => Ok(Arc::new(BwsSource::from_env(BwsSource::read_token(
            &creds.join("bws_token"),
        )?)?)),
    }
}

fn configured() -> Result<Option<Config>, String> {
    let Some(path) = std::env::var_os(CONFIG) else {
        return Ok(None);
    };
    for setting in [
        "BOOPIE_BWS_PROJECT",
        "BOOPIE_BWS_PROJECTS",
        "BWS_SERVER_URL",
    ] {
        if std::env::var_os(setting).is_some_and(|v| !v.is_empty()) {
            return Err(format!("{CONFIG} conflicts with {setting}"));
        }
    }
    Config::load(Path::new(&path)).map(Some)
}

// HashMap's default deserializer silently overwrites a duplicate. This also
// works on borrowed raw JSON, so unrelated secret values needn't be copied.
fn unique<'de, D, V>(de: D) -> Result<HashMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    let mut result = HashMap::new();
    for (key, value) in Entries::<V>::deserialize(de)?.0 {
        if result.insert(key, value).is_some() {
            return Err(serde::de::Error::custom("duplicate key"));
        }
    }
    Ok(result)
}

#[derive(Deserialize)]
#[serde(transparent)]
struct Object<'a>(#[serde(borrow, deserialize_with = "unique")] HashMap<String, &'a RawValue>);

fn object(bytes: &[u8]) -> Result<HashMap<String, &RawValue>, ()> {
    serde_json::from_slice::<Object>(bytes)
        .map(|o| o.0)
        .map_err(|_| ())
}

fn string(raw: &RawValue) -> Result<Secret, ()> {
    serde_json::from_str(raw.get()).map_err(|_| ())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default, deserialize_with = "present")]
    default: Option<Reader>,
    #[serde(default, deserialize_with = "unique")]
    named: HashMap<String, Reader>,
}

// Optional settings can be omitted but must never silently treat null as
// an instruction to use a provider default.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(de: D) -> Result<Option<T>, D::Error> {
    T::deserialize(de).map(Some)
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Reader {
    Bws {
        project: String,
        token_file: String,
        #[serde(default, deserialize_with = "present")]
        server_url: Option<String>,
    },
    Connect {
        origin: String,
        token_file: String,
        vault: String,
        #[serde(deserialize_with = "unique")]
        fields: HashMap<String, remote::Field>,
    },
    KvV2 {
        origin: String,
        token_file: String,
        mount: String,
        path: String,
    },
    Infisical {
        origin: String,
        token_file: String,
        project: String,
        environment: String,
        folder: String,
    },
    Sops {
        file: PathBuf,
        age_key_file: String,
    },
    Systemd {
        #[serde(deserialize_with = "unique")]
        credentials: HashMap<String, String>,
    },
}

impl Config {
    fn load(path: &Path) -> Result<Self, String> {
        let bytes = private(path, MAX_OUTPUT as u64)
            .map_err(|_| "cannot read private secret-store configuration")?;
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(INVALID.into());
        }
        let config: Self = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        if config.default.is_none() && config.named.is_empty()
            || config.named.len() > MAX_SCOPES
            || !config.named.keys().all(|s| valid_scope(s))
        {
            return Err(INVALID.into());
        }
        Ok(config)
    }

    fn default_reader(self, creds: &Path) -> Result<Source, String> {
        self.default
            .ok_or("console requires a default secret store")?
            .bind(creds)
    }

    fn bind(self, creds: &Path) -> Result<SecretSources, String> {
        let default = self.default.map(|r| r.bind(creds)).transpose()?;
        let mut named = HashMap::new();
        for (alias, reader) in self.named {
            named.insert(alias, reader.bind(creds)?);
        }
        Ok(SecretSources { default, named })
    }
}

impl Reader {
    fn bind(self, creds: &Path) -> Result<Source, String> {
        use remote::Target;
        let (origin, token_file, target) = match self {
            Self::Bws {
                project,
                token_file,
                server_url,
            } => {
                if server_url
                    .as_deref()
                    .is_some_and(|url| remote::origin(url).is_err())
                {
                    return Err(INVALID.into());
                }
                return Ok(Arc::new(
                    BwsSource::new(
                        crate::bws::binary()?,
                        token(creds, &token_file)?,
                        project,
                        server_url,
                    )
                    .map_err(|_| INVALID)?,
                ));
            }
            Self::Systemd { credentials } => return local::credentials(creds, credentials),
            Self::Sops { file, age_key_file } => {
                return local::encrypted(creds, file, age_key_file);
            }
            Self::Connect {
                origin,
                token_file,
                vault,
                fields,
            } => (origin, token_file, Target::Connect { vault, fields }),
            Self::KvV2 {
                origin,
                token_file,
                mount,
                path,
            } => (origin, token_file, Target::Kv { mount, path }),
            Self::Infisical {
                origin,
                token_file,
                project,
                environment,
                folder,
            } => (
                origin,
                token_file,
                Target::Shared {
                    project,
                    environment,
                    folder,
                },
            ),
        };
        remote::bind(&origin, token(creds, &token_file)?, target)
    }
}

pub(crate) fn reserved(name: &str) -> bool {
    (name.starts_with("store-token-") || name.starts_with("store-age-"))
        && std::env::var_os(CONFIG).is_some()
}

fn private(path: &Path, max: u64) -> Result<Bytes, ()> {
    match safe_file::read_path(path, max) {
        Ok(ReadFile::Bytes(bytes)) => Ok(Zeroizing::new(bytes)),
        _ => Err(()),
    }
}

fn dedicated(name: &str, prefix: &str) -> bool {
    crate::sealed::check_name(name).is_ok() && name.starts_with(prefix) && name.len() > prefix.len()
}

fn credential(creds: &Path, name: &str) -> Result<Secret, ()> {
    let bytes = match crate::sealed::read_if_sealed(creds, name).map_err(|_| ())? {
        Some(bytes) => bytes,
        None => private(&creds.join(name), 4096)?,
    };
    crate::sealed::refuse_sealed_text(name, &bytes).map_err(|_| ())?;
    Ok(Zeroizing::new(
        std::str::from_utf8(&bytes).map_err(|_| ())?.to_owned(),
    ))
}

fn token(creds: &Path, name: &str) -> Result<Secret, String> {
    if !dedicated(name, "store-token-") {
        return Err(INVALID.into());
    }
    let mut value =
        credential(creds, name).map_err(|_| "cannot read private secret-store token")?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if !acceptable(&value) || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(INVALID.into());
    }
    Ok(value)
}
