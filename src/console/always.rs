//! Standing `always` permissions and the revocations that turn them back
//! into approval.
//!
//! Configured `always` on a service, tool, SSH host or repository, and a
//! session grant of `always`, are listed on the console with where they
//! come from. Revoking one survives restart and reload. The next call or
//! signature asks again. In-flight work is rechecked before it is sent or
//! signed.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::config::TrustConfig;
use super::sessions::Session;
use crate::permission::Permission;
use crate::safe_file::{self, ReadFile};

pub(super) const FILE: &str = "always-revokes.json";
const MAX_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Revoke {
    pub vault: String,
    /// `service`, `tool`, `grant`, `ssh_host`, or `ssh_repo`.
    pub kind: String,
    /// Service name, SSH key name, or session id for a grant.
    pub name: String,
    /// Tool, host label, or repo pattern. Empty for a whole service.
    pub target: String,
    pub by: String,
    pub unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlwaysView {
    pub vault: String,
    pub kind: String,
    pub name: String,
    pub target: String,
    pub source: String,
    pub session_id: Option<String>,
}

#[derive(Default)]
pub(super) struct Store {
    path: PathBuf,
    items: Vec<Revoke>,
}

impl Store {
    pub(super) fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(FILE);
        let items = match safe_file::read_path(&path, MAX_BYTES) {
            Ok(ReadFile::Missing) => Vec::new(),
            Ok(ReadFile::Bytes(bytes)) => serde_json::from_slice(&bytes)
                .map_err(|_| format!("{FILE}: not the expected JSON shape"))?,
            Ok(ReadFile::Skip(why)) => return Err(format!("{FILE}: refused ({why})")),
            Err(e) => return Err(format!("{FILE}: cannot read ({e})")),
        };
        Ok(Self { path, items })
    }

    pub(super) fn revoked(&self, vault: &str, kind: &str, name: &str, target: &str) -> bool {
        self.items.iter().any(|item| {
            item.vault == vault && item.kind == kind && item.name == name && item.target == target
        })
    }

    pub(super) fn add(&mut self, item: Revoke) -> Result<(), String> {
        if self.revoked(&item.vault, &item.kind, &item.name, &item.target) {
            return Err("that always permission is already revoked".into());
        }
        self.items.push(item);
        self.save()
    }

    fn save(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.items)
            .map_err(|_| format!("{FILE}: cannot encode"))?;
        let parent = self
            .path
            .parent()
            .ok_or_else(|| format!("{FILE}: missing state directory"))?;
        let dir = safe_file::open_dir(parent).map_err(|e| format!("{FILE}: {e}"))?;
        safe_file::write_in_dir(&dir, FILE, &bytes)
            .map_err(|e| format!("{FILE}: cannot write ({e})"))
    }
}

pub(super) fn listed(config: &TrustConfig, sessions: &[Session], store: &Store) -> Vec<AlwaysView> {
    let mut out = Vec::new();
    for vault in &config.vaults {
        for service in &vault.services {
            if service.permission == Permission::Always
                && !store.revoked(&vault.name, "service", &service.name, "")
            {
                out.push(AlwaysView {
                    vault: vault.name.clone(),
                    kind: "service".into(),
                    name: service.name.clone(),
                    target: String::new(),
                    source: "trust config".into(),
                    session_id: None,
                });
            }
            for tool in &service.tools {
                if tool.permission == Permission::Always
                    && !store.revoked(&vault.name, "tool", &service.name, &tool.name)
                {
                    out.push(AlwaysView {
                        vault: vault.name.clone(),
                        kind: "tool".into(),
                        name: service.name.clone(),
                        target: tool.name.clone(),
                        source: "trust config".into(),
                        session_id: None,
                    });
                }
            }
        }
        for key in &vault.ssh_keys {
            for host in &key.hosts {
                if host.permission == Permission::Always
                    && !store.revoked(&vault.name, "ssh_host", &key.name, &host.name)
                {
                    out.push(AlwaysView {
                        vault: vault.name.clone(),
                        kind: "ssh_host".into(),
                        name: key.name.clone(),
                        target: host.name.clone(),
                        source: "trust config".into(),
                        session_id: None,
                    });
                }
            }
            for repo in &key.repos {
                if repo.permission == Permission::Always
                    && !store.revoked(&vault.name, "ssh_repo", &key.name, &repo.repo)
                {
                    out.push(AlwaysView {
                        vault: vault.name.clone(),
                        kind: "ssh_repo".into(),
                        name: key.name.clone(),
                        target: repo.repo.clone(),
                        source: "trust config".into(),
                        session_id: None,
                    });
                }
            }
        }
    }
    for session in sessions {
        if session.stopped {
            continue;
        }
        for grant in &session.grants {
            if grant.permission != Permission::Always {
                continue;
            }
            let target = grant.tool.clone().unwrap_or_default();
            out.push(AlwaysView {
                vault: session.vault.clone(),
                kind: "grant".into(),
                name: grant.service.clone(),
                target,
                source: format!("session grant ({})", session.label),
                session_id: Some(session.id.clone()),
            });
        }
    }
    out
}
