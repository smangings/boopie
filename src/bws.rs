//! Current secret store: Bitwarden Secrets Manager, through the `bws` CLI.
//!
//! This is one implementation of the secret-store role. A fetch lists one
//! project, so it does not decrypt every secret the token can read. The
//! access token is placed in the child environment and nowhere else: not in
//! an argument, a log line, a grant file, or the value returned to the
//! client. Other secrets the CLI prints are dropped before this returns.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use crate::identities::{valid_env_name, valid_scope};
use crate::safe_file::{self, ReadFile};

const MAX_SCOPES: usize = 64;
const MAX_TOKEN: u64 = 4096;
const MAX_OUTPUT: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);

// TODO: 1Password Connect or service accounts, HashiCorp Vault or OpenBao,
// Infisical, SOPS-encrypted files, and cloud secret managers. Bitwarden
// Secrets Manager via `bws` is the only secret store behind this trait today.
pub trait SecretSource: Send + Sync {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>>;
}

/// Each source is bound to one store scope. An unknown alias is never a
/// request for the default, even if that source has the same key.
#[derive(Default)]
pub struct SecretSources {
    pub default: Option<Arc<dyn SecretSource>>,
    pub named: HashMap<String, Arc<dyn SecretSource>>,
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

pub struct BwsSource {
    bin: PathBuf,
    token: Arc<Zeroizing<String>>,
    project: String,
    server_url: Option<String>,
}

impl std::fmt::Debug for BwsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BwsSource")
            .field("bin", &self.bin)
            .field("token", &"[redacted]")
            .field("project", &"[redacted]")
            .finish()
    }
}

impl BwsSource {
    pub fn new(
        bin: PathBuf,
        token: Zeroizing<String>,
        project: String,
        server_url: Option<String>,
    ) -> Result<Self, String> {
        Self::bind(bin, Arc::new(token), project, server_url)
    }

    fn bind(
        bin: PathBuf,
        token: Arc<Zeroizing<String>>,
        project: String,
        server_url: Option<String>,
    ) -> Result<Self, String> {
        check_token(token.as_str())?;
        let project = required_project(Some(project.as_str()))?;
        if let Some(url) = &server_url {
            check_server_url(url)?;
        }
        Ok(Self {
            bin,
            token,
            project,
            server_url,
        })
    }

    /// Console services only use the default project.
    pub fn from_env(token: Zeroizing<String>) -> Result<Self, String> {
        let project = required_project(setting("BOOPIE_BWS_PROJECT")?.as_deref())?;
        Self::new(binary()?, token, project, setting("BWS_SERVER_URL")?)
    }

    /// Broker grants select a source by alias, not by provider project ID.
    pub fn scoped_from_env(token: Zeroizing<String>) -> Result<SecretSources, String> {
        let bin = binary()?;
        let token = Arc::new(token);
        let url = setting("BWS_SERVER_URL")?;
        let bind = |project| -> Result<Arc<dyn SecretSource>, String> {
            Ok(Arc::new(Self::bind(
                bin.clone(),
                token.clone(),
                project,
                url.clone(),
            )?))
        };
        let default = setting("BOOPIE_BWS_PROJECT")?.map(bind).transpose()?;
        let mut named = HashMap::new();
        if let Some(list) = setting("BOOPIE_BWS_PROJECTS")? {
            for (alias, project) in parse_projects(&list)? {
                named.insert(alias.to_owned(), bind(project.to_owned())?);
            }
        }
        if default.is_none() && named.is_empty() {
            return Err("configure BOOPIE_BWS_PROJECT or BOOPIE_BWS_PROJECTS".into());
        }
        Ok(SecretSources { default, named })
    }

    /// `bws_token` at `path`, or `bws_token.sealed` beside it.
    pub fn read_token(path: &Path) -> Result<Zeroizing<String>, String> {
        let sealed = match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
            (Some(dir), Some(name)) => crate::sealed::read_if_sealed(dir, name)?,
            _ => None,
        };
        let bytes = match sealed {
            Some(bytes) => bytes,
            None => match safe_file::read_path(path, MAX_TOKEN)? {
                ReadFile::Bytes(bytes) => Zeroizing::new(bytes),
                ReadFile::Missing => return Err("bws_token: missing".into()),
                ReadFile::Skip(why) => return Err(format!("bws_token: refused ({why})")),
            },
        };
        crate::sealed::refuse_sealed_text("bws_token", &bytes)?;
        let mut text = Zeroizing::new(
            String::from_utf8(bytes.to_vec()).map_err(|_| "bws_token: not UTF-8".to_string())?,
        );
        if text.ends_with('\n') {
            text.pop();
        }
        if text.ends_with('\r') {
            text.pop();
        }
        check_token(&text)?;
        Ok(text)
    }
}

pub(crate) fn setting(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok((!value.is_empty()).then_some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(format!("{name} must be UTF-8")),
    }
}

fn binary() -> Result<PathBuf, String> {
    Ok(setting("BOOPIE_BWS_BIN")?
        .unwrap_or_else(|| "bws".into())
        .into())
}

pub(crate) fn parse_projects(list: &str) -> Result<HashMap<&str, &str>, String> {
    const INVALID: &str =
        "BOOPIE_BWS_PROJECTS must be a comma-separated list of unique alias=UUID pairs";
    let mut projects = HashMap::new();
    for pair in list.split(',') {
        if projects.len() >= MAX_SCOPES {
            return Err(format!(
                "BOOPIE_BWS_PROJECTS allows at most {MAX_SCOPES} scopes"
            ));
        }
        let (alias, project) = pair.split_once('=').ok_or(INVALID)?;
        if !valid_scope(alias)
            || !valid_project(project)
            || projects.insert(alias, project).is_some()
        {
            return Err(INVALID.into());
        }
    }
    Ok(projects)
}

fn check_token(token: &str) -> Result<(), String> {
    if token.is_empty() || token.len() > 4096 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("bws_token: must be one line of 1-4096 visible ASCII characters".into());
    }
    Ok(())
}

fn check_server_url(url: &str) -> Result<(), String> {
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || url.ends_with('/')
        || url.len() > 512
        || url.contains('@')
        || url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || !b.is_ascii())
    {
        return Err(
            "BWS_SERVER_URL must be an http:// or https:// URL without a user or a trailing /"
                .into(),
        );
    }
    Ok(())
}

fn required_project(value: Option<&str>) -> Result<String, String> {
    match value {
        Some(id) if valid_project(id) => Ok(id.to_owned()),
        Some(_) => Err("BOOPIE_BWS_PROJECT must be a UUID".into()),
        None => Err("BOOPIE_BWS_PROJECT is required when the secret store is used".into()),
    }
}

pub(crate) fn valid_project(id: &str) -> bool {
    if id.len() != 36 {
        return false;
    }
    let parts: Vec<&str> = id.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    parts.len() == lens.len()
        && parts
            .iter()
            .zip(lens)
            .all(|(part, len)| part.len() == len && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl SecretSource for BwsSource {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>> {
        Box::pin(async move { self.fetch_async(name).await })
    }
}

impl BwsSource {
    async fn fetch_async(&self, name: &str) -> Result<Zeroizing<String>, String> {
        if !valid_env_name(name) {
            return Err("secret store: name is not an environment variable name".into());
        }
        let mut cmd = Command::new(&self.bin);
        cmd.arg("secret")
            .arg("list")
            .arg(&self.project)
            .arg("--output")
            .arg("json");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd.env("BWS_ACCESS_TOKEN", self.token.as_str());
        if let Some(url) = &self.server_url {
            cmd.env("BWS_SERVER_URL", url);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("secret store: cannot start ({})", e.kind()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "secret store: no output".to_string())?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("secret-store-read".into())
            .spawn(move || {
                let _ = tx.send(read_capped(&mut stdout));
            })
            .map_err(|_| "secret store: cannot read its output".to_string())?;
        let started = Instant::now();
        let mut early: Option<Zeroizing<Vec<u8>>> = None;
        let status = loop {
            if early.is_none() {
                match rx.try_recv() {
                    Ok(Ok(buf)) => early = Some(buf),
                    Ok(Err(err)) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(err);
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("secret store: cannot read its output".into());
                    }
                }
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() > TIMEOUT => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = rx.recv();
                    return Err("secret store: timed out".into());
                }
                Ok(None) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(e) => {
                    let _ = child.kill();
                    return Err(format!("secret store: cannot wait ({})", e.kind()));
                }
            }
        };
        let buf = match early {
            Some(buf) => buf,
            None => match rx.recv() {
                Ok(Ok(buf)) => buf,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err("secret store: cannot read its output".into()),
            },
        };
        if !status.success() {
            return Err("secret store: list failed".into());
        }
        take_one(&buf, name)
    }
}

#[derive(serde::Deserialize)]
struct Row {
    key: String,
    value: String,
}

fn read_capped(stdout: &mut std::process::ChildStdout) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 8192];
    loop {
        let n = std::io::Read::read(stdout, &mut chunk)
            .map_err(|e| format!("bws: cannot read its output ({})", e.kind()))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > MAX_OUTPUT {
            return Err("bws: output is too large".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn take_one(buf: &[u8], name: &str) -> Result<Zeroizing<String>, String> {
    let mut rows: Vec<Row> = serde_json::from_slice(buf).map_err(|e| {
        format!(
            "bws: output is not a list of secrets (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    let mut found: Option<Zeroizing<String>> = None;
    for row in &mut rows {
        if row.key == name {
            if found.is_some() {
                row.value.zeroize();
                row.key.zeroize();
                return Err("bws: secret key is not unique".into());
            }
            let value = Zeroizing::new(std::mem::take(&mut row.value));
            if !acceptable(&value) {
                return Err("bws: secret value is empty or too large".into());
            }
            found = Some(value);
        }
        row.value.zeroize();
        row.key.zeroize();
    }
    found.ok_or_else(|| "bws: secret was not found".into())
}

pub fn acceptable(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.as_bytes().contains(&0)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::OpenOptionsExt;

    use super::*;
    use crate::testutil::temp_dir;

    #[tokio::test]
    async fn the_token_is_not_an_argument_and_is_not_the_value() {
        let root = temp_dir("bws");
        let bin = root.join("bws");
        let project = "01234567-89ab-cdef-0123-456789abcdef";
        let script = format!(
            r#"#!/bin/sh
found=
for a in "$@"; do
  case $a in
    *canary-token*) exit 3 ;;
    {project}) found=1 ;;
  esac
done
test -n "$found" || exit 4
printf '%s' '[{{"key":"FOO","value":"s3cret","id":"1"}}]'
"#
        );
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o700)
            .open(&bin)
            .expect("script");
        use std::io::Write;
        file.write_all(script.as_bytes()).expect("write");
        drop(file);
        let source = BwsSource::new(
            bin,
            Zeroizing::new("canary-token".into()),
            project.into(),
            None,
        )
        .expect("source");
        let value = source.fetch("FOO").await.expect("fetch");
        assert_eq!(value.as_str(), "s3cret");
        assert!(!value.contains("canary-token"));
    }

    #[test]
    fn the_token_file_may_be_sealed() {
        let dir = temp_dir("bws-sealed");
        let token = format!("0.{}", crate::util::random_hex(16));
        let key = crate::sealed::SealKey::generate();
        crate::testutil::seal_file(&dir, &key, "bws_token", format!("{token}\n").as_bytes());
        let read = BwsSource::read_token(&dir.join("bws_token")).expect("sealed token");
        assert_eq!(read.as_str(), token);

        crate::testutil::write_private(&dir.join("bws_token"), token.as_bytes());
        let both = BwsSource::read_token(&dir.join("bws_token")).expect_err("both");
        assert!(both.contains("both exist"), "{both}");
        assert!(!both.contains(&token), "{both}");
        std::fs::remove_file(dir.join("bws_token.sealed")).expect("rm");
        assert_eq!(
            BwsSource::read_token(&dir.join("bws_token"))
                .expect("plain")
                .as_str(),
            token
        );
    }

    #[test]
    fn scope_configuration_is_bounded_unambiguous_and_redacted() {
        let id = "01234567-89ab-cdef-0123-456789abcdef";
        let valid = (0..MAX_SCOPES)
            .map(|n| format!("scope{n}={id}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_projects(&valid).expect("scopes").len(), MAX_SCOPES);
        for bad in [
            format!("{valid},extra={id}"),
            format!("canary={id},canary={id}"),
            format!("={id}"),
            format!("canary={id},"),
            format!("bad alias={id}"),
            format!("{}={id}", "a".repeat(33)),
            "canary=bad-id".to_owned(),
            "canary".to_owned(),
        ] {
            let err = parse_projects(&bad).expect_err("bad scope list");
            assert!(!err.contains(id) && !err.contains("canary") && !err.contains("bad-id"));
        }
    }

    #[test]
    fn a_missing_or_bad_project_is_refused() {
        assert!(required_project(None).is_err());
        assert!(required_project(Some("not-a-uuid")).is_err());
        assert!(required_project(Some("01234567-89ab-cdef-0123-456789abcdef")).is_ok());
    }
}
