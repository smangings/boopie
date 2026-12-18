//! Separate from SecretSource: a scoped writer can prepare one change, not
//! return a secret. Its errors must not transport diagnostics across this boundary.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

use crate::admin_api::SecretAction;
use crate::bws::{self, BwsSource};

#[async_trait]
pub(crate) trait SecretWriter: Send + Sync {
    /// Stable across token changes, distinct across store targets. Never use a value or token.
    fn age_key(&self, name: &str) -> String;
    async fn prepare(&self, action: SecretAction, name: &str) -> Result<Box<dyn Prepared>, ()>;
}

#[async_trait]
pub(crate) trait Prepared: Send {
    /// Check the same target and revision again after any approval wait.
    async fn recheck(&mut self) -> Result<(), ()>;
    /// Consuming: once dispatched, any failure has an uncertain outcome.
    async fn commit(self: Box<Self>, value: &str) -> Result<(), ()>;
}

/// The example adapter uses the SDK because the store CLI takes values in argv.
pub(crate) struct Sdk {
    python: PathBuf,
    organization: String,
    server: Option<String>,
    token: Zeroizing<String>,
}

impl Sdk {
    pub(crate) fn load(
        dir: &Path,
        python: PathBuf,
        organization: String,
    ) -> Result<(Arc<Self>, HashMap<String, String>), String> {
        let server = bws::setting("BWS_SERVER_URL")?;
        if !python.is_absolute()
            || !python.is_file()
            || !bws::valid_project(&organization)
            || server
                .as_deref()
                .is_some_and(|s| crate::config::check_origin(s).is_err())
        {
            return Err("invalid secret writer settings".into());
        }
        let mut projects = HashMap::new();
        if let Some(project) = bws::setting("BOOPIE_BWS_PROJECT")? {
            if !bws::valid_project(&project) {
                return Err("invalid default writer project".into());
            }
            projects.insert(String::new(), project);
        }
        if let Some(list) = bws::setting("BOOPIE_BWS_PROJECTS")? {
            for (scope, id) in bws::parse_projects(&list)? {
                projects.insert(scope.into(), id.into());
            }
        }
        let token = BwsSource::read_token(&dir.join("writer_token"))
            .map_err(|_| "cannot load private writer_token")?;
        Ok((
            Arc::new(Self {
                python,
                organization,
                server,
                token,
            }),
            projects,
        ))
    }

    pub(crate) fn bind(self: &Arc<Self>, project: String) -> Box<dyn SecretWriter> {
        Box::new(Scoped {
            sdk: self.clone(),
            project,
        })
    }
}

struct Scoped {
    sdk: Arc<Sdk>,
    project: String,
}

#[derive(Serialize)]
struct Setup<'a> {
    organization: &'a str,
    project: &'a str,
    server: Option<&'a str>,
    token: &'a str,
    name: &'a str,
    action: SecretAction,
}

struct Helper(Child);

impl Helper {
    async fn exchange(&mut self, input: impl Serialize, expected: u8) -> Result<(), ()> {
        let mut line = Zeroizing::new(Vec::with_capacity(32 * 1024));
        serde_json::to_writer(&mut *line, &input).map_err(|_| ())?;
        line.push(b'\n');
        if line.len() > 32 * 1024 {
            return Err(());
        }
        self.0
            .stdin
            .as_mut()
            .ok_or(())?
            .write_all(&line)
            .await
            .map_err(|_| ())?;
        let byte = self
            .0
            .stdout
            .as_mut()
            .ok_or(())?
            .read_u8()
            .await
            .map_err(|_| ())?;
        (byte == expected).then_some(()).ok_or(())
    }
}

const HELPER: &str = include_str!("secret_writer.py");

#[async_trait]
impl SecretWriter for Scoped {
    fn age_key(&self, name: &str) -> String {
        use sha2::{Digest, Sha256};
        // Origins cannot contain NUL; organization and project are UUIDs.
        let target = format!(
            "sdk\0{}\0{}\0{}\0{name}",
            self.sdk.server.as_deref().unwrap_or_default(),
            self.sdk.organization.to_ascii_lowercase(),
            self.project.to_ascii_lowercase(),
        );
        hex::encode(Sha256::digest(target))
    }

    async fn prepare(&self, action: SecretAction, name: &str) -> Result<Box<dyn Prepared>, ()> {
        let sdk = &self.sdk;
        let child = Command::new(&sdk.python)
            .env_clear()
            .current_dir("/")
            .args(["-I", "-B", "-c", HELPER])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| ())?;
        let mut helper = Helper(child);
        helper
            .exchange(
                Setup {
                    organization: &sdk.organization,
                    project: &self.project,
                    server: sdk.server.as_deref(),
                    token: &sdk.token,
                    name,
                    action,
                },
                b'P',
            )
            .await?;
        Ok(Box::new(helper))
    }
}

#[async_trait]
impl Prepared for Helper {
    async fn recheck(&mut self) -> Result<(), ()> {
        self.exchange("check", b'R').await
    }

    async fn commit(mut self: Box<Self>, value: &str) -> Result<(), ()> {
        self.exchange(value, b'C').await?;
        self.0
            .wait()
            .await
            .map_err(|_| ())?
            .success()
            .then_some(())
            .ok_or(())
    }
}
