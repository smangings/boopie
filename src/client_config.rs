//! Optional per-user client profiles. Never search the working directory or
//! use the console's trust configuration. Only the operation that needs a
//! credential opens its file.

use std::collections::BTreeMap;
use std::env;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{Mode, OFlags, open, openat};
use rustix::io::Errno;
use serde::Deserialize;

use crate::agent_cli::{AgentEnv, SESSION_VAR};
use crate::safe_file::{self, ReadFile};
use crate::{run, secrets, util};

const MAX_CONFIG: u64 = 64 * 1024;
const INVALID: &str = "invalid client config.toml; use only profile names, URLs and file paths";

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    default_profile: Option<String>,
    #[serde(default)]
    profiles: BTreeMap<String, Profile>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    proxy_url: Option<String>,
    session_file: Option<String>,
    relay_url: Option<String>,
    identity_file: Option<String>,
}

fn variable(name: &str) -> Result<Option<String>, String> {
    match env::var(name) {
        Ok(value) => Ok(Some(value).filter(|s| !s.is_empty())),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(format!("{name} must be UTF-8")),
    }
}

fn check_path(value: &str) -> Result<(), String> {
    let path = Path::new(value);
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.components().any(|c| c == Component::ParentDir)
        || value.chars().any(util::is_display_control)
    {
        return Err("client credential files need absolute paths without .. or controls".into());
    }
    Ok(())
}

// HOME may itself be symlinked or unavailable to an environment-only
// client. Pin it once, then refuse symlinks at every step below it.
fn read_config_file() -> Result<ReadFile, String> {
    let Some(home) = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    else {
        return Ok(ReadFile::Missing);
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut dir = match open(home.join("."), flags, Mode::empty()) {
        Ok(dir) => dir,
        Err(Errno::NOENT | Errno::NOTDIR | Errno::ACCESS | Errno::PERM | Errno::LOOP) => {
            return Ok(ReadFile::Missing);
        }
        Err(_) => return Err("cannot open home directory".into()),
    };
    for name in [".config", "boopie"] {
        dir = match openat(&dir, name, flags | OFlags::NOFOLLOW, Mode::empty()) {
            Ok(dir) => dir,
            Err(Errno::NOENT) => return Ok(ReadFile::Missing),
            Err(_) => {
                return Err(format!(
                    "cannot open {name} directory without following links"
                ));
            }
        };
    }
    let file = safe_file::read_in_dir(&dir, "config.toml", MAX_CONFIG)?;
    if !matches!(file, ReadFile::Missing) {
        safe_file::require_private_dir(&dir)?;
    }
    Ok(file)
}

impl Config {
    fn read() -> Result<Self, String> {
        let bytes = match read_config_file().map_err(|err| format!("client config.toml: {err}"))? {
            ReadFile::Missing => return Ok(Self::default()),
            ReadFile::Skip(why) => return Err(format!("client config.toml refused ({why})")),
            ReadFile::Bytes(bytes) => bytes,
        };
        // TOML diagnostics include the rejected line, possibly an inline secret.
        let config: Self = toml::from_slice(&bytes).map_err(|_| INVALID)?;
        for (name, profile) in &config.profiles {
            if !secrets::valid_name(name) {
                return Err(INVALID.into());
            }
            if let Some(url) = &profile.proxy_url {
                run::check_proxy_url(url)?;
            }
            if let Some(url) = &profile.relay_url {
                run::check_relay_url(url)?;
                // Do not allow a token in a URL path in the config. Existing
                // relays mounted at a subpath can still use BOOPIE_RELAY_URL.
                if !url
                    .strip_prefix("wss://")
                    .is_some_and(|s| !s.strip_suffix('/').unwrap_or(s).contains('/'))
                {
                    return Err("a profile relay_url cannot contain a path".into());
                }
            }
            for path in [&profile.session_file, &profile.identity_file]
                .into_iter()
                .flatten()
            {
                check_path(path)?;
            }
        }
        Ok(config)
    }
}

/// The selected profile and command-line options, without any credentials.
pub struct ClientConfig {
    pub name: Option<String>,
    profile: Profile,
    identity_file: Option<String>,
}

impl ClientConfig {
    /// No selection means environment only, even if there is just one entry.
    pub fn load(name: Option<String>, identity_file: Option<String>) -> Result<Self, String> {
        let mut config = Config::read()?;
        let name = match name {
            Some(name) => Some(name),
            None => variable("BOOPIE_PROFILE")?.or(config.default_profile),
        };
        let profile = match &name {
            Some(name) => config
                .profiles
                .remove(name)
                .ok_or("unknown client profile")?,
            None => Profile::default(),
        };
        if let Some(path) = &identity_file {
            check_path(path)?;
        }
        Ok(Self {
            name,
            profile,
            identity_file,
        })
    }

    pub fn agent(&self) -> Result<AgentEnv, String> {
        let proxy = variable(run::proxy_url_var())?;
        let mut session_file = variable(run::session_file_var())?;
        let session = if session_file.is_none() {
            variable(SESSION_VAR)?
        } else {
            None
        };
        // Neither inherited source is bound to a profile's destination.
        // Require the pair before reading a file or applying any defaults.
        if session_file.is_some() || session.is_some() {
            if proxy.is_none() && self.profile.proxy_url.is_some() {
                return Err(
                    "set BOOPIE_PROXY_URL alongside BOOPIE_SESSION_FILE or BOOPIE_SESSION".into(),
                );
            }
        } else {
            // A file in the profile is trusted only for that profile's proxy.
            if self.profile.session_file.is_some()
                && proxy.is_some()
                && proxy != self.profile.proxy_url
            {
                return Err(
                    "changing BOOPIE_PROXY_URL requires BOOPIE_SESSION_FILE or BOOPIE_SESSION"
                        .into(),
                );
            }
            session_file.clone_from(&self.profile.session_file);
        }
        if let Some(path) = &session_file {
            check_path(path)?;
        }
        Ok(AgentEnv {
            proxy_url: proxy.or_else(|| self.profile.proxy_url.clone()),
            session_file,
            session,
        })
    }

    /// The relay authenticates the broker by the fingerprint in the pairing
    /// file, not by the proxy used for HTTP traffic.
    pub fn relay(&self) -> Result<(PathBuf, String), String> {
        let path = match &self.identity_file {
            Some(path) => path.clone(),
            None => variable(run::identity_file_var())?
                .or_else(|| self.profile.identity_file.clone())
                .ok_or("BOOPIE_IDENTITY_FILE is not set")?,
        };
        check_path(&path)?;
        let url = variable(run::relay_url_var())?
            .or_else(|| self.profile.relay_url.clone())
            .ok_or("BOOPIE_RELAY_URL is not set")?;
        run::check_relay_url(&url)?;
        Ok((PathBuf::from(path), url))
    }
}
