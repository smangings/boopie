//! Install a skill and declarative settings, never shell code or a running
//! adapter's environment. Only `exec --attached` consumes the settings.

use std::env;
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::path::{Component, PathBuf};
use std::process::ExitCode;

use rustix::fs::{Mode, OFlags, fstat, mkdirat, openat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use super::{PROXY_URL, check_proxy_url, https};
use crate::safe_file::{self, ReadFile};
use crate::util::is_display_control;

const USAGE: &str = "usage: boopie attach <claude|codex|generic> [--dry-run]";
const SETTINGS: &str = "proxy.json";
const LIMIT: u64 = 16 * 1024;
const INVALID: &str = "invalid attached proxy settings";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Claude,
    Codex,
    Generic,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(rename = "BOOPIE_PROXY_URL")]
    proxy: String,
    #[serde(
        rename = "BOOPIE_PROXY_CA_FILE",
        skip_serializing_if = "Option::is_none"
    )]
    ca: Option<PathBuf>,
}

impl Settings {
    fn from_env() -> Result<Self, String> {
        let settings = Self {
            proxy: env::var(PROXY_URL).map_err(|_| "set BOOPIE_PROXY_URL to http://host:port")?,
            ca: env::var_os(https::CA_FILE).map(PathBuf::from),
        };
        settings.validate()?;
        if settings
            .ca
            .as_deref()
            .is_some_and(|path| !https::valid_bundle(path))
        {
            return Err("BOOPIE_PROXY_CA_FILE must name a public PEM bundle".into());
        }
        Ok(settings)
    }

    fn validate(&self) -> Result<(), String> {
        check_proxy_url(&self.proxy)?;
        // Refuse even a misplaced session (e.g. pasted into a file name).
        let contains_token = |s: &str| {
            s.split(|c: char| !c.is_ascii_hexdigit())
                .any(|s| s.len() >= 64)
        };
        if contains_token(&self.proxy) {
            return Err(INVALID.into());
        }
        if let Some(path) = &self.ca {
            let text = path.to_str().ok_or(INVALID)?;
            if !path.is_absolute()
                || path.components().any(|c| c == Component::ParentDir)
                || text.chars().any(is_display_control)
                || contains_token(text)
            {
                return Err(INVALID.into());
            }
        }
        Ok(())
    }
}

impl Target {
    pub(super) fn parse(name: Option<&str>) -> Result<Self, &'static str> {
        match name {
            Some("claude") => Ok(Self::Claude),
            Some("codex") => Ok(Self::Codex),
            Some("generic") => Ok(Self::Generic),
            _ => Err("expected claude, codex or generic"),
        }
    }

    fn layout(self) -> (&'static str, [&'static str; 3]) {
        match self {
            Self::Claude => ("claude", [".claude", "skills", "boopie"]),
            Self::Codex => ("codex", [".agents", "skills", "boopie"]),
            Self::Generic => ("generic", [".config", "boopie", "attach"]),
        }
    }

    // Pin each component, including HOME. Existing shared config roots may
    // be readable, but another user must not be able to replace a child.
    fn directory(self, create: bool) -> Result<Option<OwnedFd>, String> {
        let home = env::var_os("HOME").ok_or("set HOME to an absolute directory")?;
        let mut dir = safe_file::open_dir(&PathBuf::from(home))?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        for name in self.layout().1 {
            let stat = fstat(&dir).map_err(|_| "cannot check agent directory")?;
            if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o022 != 0 {
                return Err("agent directories must be yours and not writable by others".into());
            }
            dir = match openat(&dir, name, flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) if !create => return Ok(None),
                Err(Errno::NOENT) => {
                    mkdirat(&dir, name, Mode::RWXU).map_err(|_| "cannot create agent directory")?;
                    openat(&dir, name, flags, Mode::empty())
                        .map_err(|_| "cannot open agent directory")?
                }
                Err(_) => return Err("cannot open agent directory without following links".into()),
            };
        }
        safe_file::require_private_dir(&dir)?;
        Ok(Some(dir))
    }

    fn install(self, dry_run: bool) -> Result<(), String> {
        let settings = Settings::from_env()?;
        let transport = if settings.ca.is_some() {
            "Use HTTPS with a proxy-aware tool and the configured public CA."
        } else {
            "HTTP only: use a tool that authenticates to Boopie. Do not make direct HTTPS calls."
        };
        let mut json = serde_json::to_vec_pretty(&settings).map_err(|_| INVALID)?;
        json.push(b'\n');
        if json.len() as u64 > LIMIT {
            return Err(INVALID.into());
        }
        let (target, _) = self.layout();
        let skill = format!(
            "---\nname: boopie\ndescription: Use Boopie for service API calls with proxy credentials and approval.\n---\n\n\
             List permitted services with `boopie services`. Preview the request with\n\
             `boopie check METHOD URL` (use the http:// form for check). Stop on denial.\n\
             Run only the service tool through `boopie exec --attached {target} -- TOOL ARGS...`.\n\
             {transport}\n\
             Never print credentials or proxy variables, disable verification or bypass approval.\n"
        );
        let dir = self.directory(!dry_run)?;
        let mut missing = Vec::new();
        // Preflight both files before publishing either; install the skill last.
        for (name, bytes) in [(SETTINGS, json.as_slice()), ("SKILL.md", skill.as_bytes())] {
            let existing = match &dir {
                Some(dir) => safe_file::read_in_dir(dir, name, LIMIT)?,
                None => ReadFile::Missing,
            };
            match existing {
                ReadFile::Missing => missing.push((name, bytes)),
                ReadFile::Bytes(old) if old == bytes => {}
                _ => return Err(format!("refusing to replace existing or unsafe {name}")),
            }
        }
        let action = if missing.is_empty() {
            "unchanged"
        } else if dry_run {
            "would install"
        } else {
            let dir = dir.ok_or("missing agent directory")?;
            for (name, bytes) in missing {
                safe_file::create_in_dir(&dir, name, bytes)?;
            }
            "installed"
        };
        println!("{target}: {action}");
        Ok(())
    }

    /// The normal client must independently resolve a proxy/session pair.
    /// This file pins that destination; it can never redirect a bearer.
    pub(super) fn ca_for(self, proxy: Option<&str>) -> Result<Option<PathBuf>, String> {
        let dir = self.directory(false)?.ok_or("attachment not installed")?;
        let ReadFile::Bytes(bytes) = safe_file::read_in_dir(&dir, SETTINGS, LIMIT)? else {
            return Err("missing or unsafe attached proxy settings".into());
        };
        let settings: Settings = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        settings.validate()?;
        if proxy != Some(&settings.proxy) {
            return Err("session proxy does not match the attachment".into());
        }
        if env::var_os(https::CA_FILE).is_some_and(|p| settings.ca.as_deref() != Some(p.as_ref())) {
            return Err("BOOPIE_PROXY_CA_FILE conflicts with the attachment".into());
        }
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            if let Some(value) = env::var_os(key)
                && !value.is_empty()
                && !(matches!(key, "HTTP_PROXY" | "http_proxy") && value == settings.proxy.as_str())
            {
                return Err("run attached tools outside other proxy environments".into());
            }
        }
        Ok(settings.ca)
    }
}

pub fn command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let first = args.next();
    let name = first.as_ref().and_then(|arg| arg.to_str());
    if matches!(name, Some("--help" | "-h")) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let option = args.next();
    let dry_run = option.as_deref() == Some("--dry-run".as_ref());
    let Ok(target) = Target::parse(name) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if (option.is_some() && !dry_run) || args.next().is_some() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match target.install(dry_run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("boopie: {message}");
            ExitCode::FAILURE
        }
    }
}
