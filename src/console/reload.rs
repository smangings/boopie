//! Reloading the trust config without a restart: on `SIGHUP`, and with
//! `boopie admin reload`.
//!
//! The file is parsed and checked first, the way startup checks it: every
//! `value_file` can be read, and a `secret` has a secret store to come from.
//! On any error the old config stays, and the reason is logged and audited.
//! Otherwise, under the console lock, each session loses the services that
//! are no longer in its vault and any stale always grants. Stale restrictions
//! cover the service. Sessions are saved, the new config takes over, and
//! approval windows that no longer fit are closed. A call that is already
//! waiting for approval is checked against the new config when it is
//! released. Every reload is audited, whether it took effect or not.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::windows::Closed;
use super::{ApprovalState, ApprovalView, Console, OpError, TrustConfig, check_credentials, lock};

/// What one reload removed or restricted for one session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionChange {
    pub id: String,
    pub label: String,
    pub removed_services: Vec<String>,
    /// `service` for a whole-service grant, `service/tool` for a tool's.
    pub removed_grants: Vec<String>,
    /// Restrictions that now apply to the entire service.
    #[serde(default)]
    pub limited_grants: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadReport {
    pub vaults: Vec<String>,
    pub services: usize,
    pub sessions_changed: Vec<SessionChange>,
    pub windows_closed: usize,
}

impl Console {
    /// Read the trust config file again and put it in force. `by` is who
    /// asked, for the log: `SIGHUP`, or the admin CLI's peer.
    pub fn reload(&self, by: &str) -> Result<ReloadReport, OpError> {
        // Serialize both entry points from the first read through the audit.
        // Do not hold the request lock while reading config or credentials.
        let _reload = lock(&self.reload_lock);
        match self.try_reload() {
            Ok((report, closed)) => {
                eprintln!(
                    "boopie: trust config reloaded ({by}): vaults {}, {} session(s) changed",
                    if report.vaults.is_empty() {
                        "(none)".to_string()
                    } else {
                        report.vaults.join(", ")
                    },
                    report.sessions_changed.len()
                );
                self.audit(
                    "config_reload",
                    json!({
                        "by": by,
                        "vaults": report.vaults,
                        "services": report.services,
                        "sessions_changed": report.sessions_changed,
                        "windows_closed": report.windows_closed,
                    }),
                );
                self.audit_closed(&closed, "window_revoke", by, "reload");
                Ok(report)
            }
            Err(err) => {
                eprintln!(
                    "boopie: trust config reload refused ({by}), the old config stays: {err}"
                );
                self.audit("config_reload_failed", json!({"by": by, "error": err}));
                Err(OpError::invalid(err))
            }
        }
    }

    fn try_reload(&self) -> Result<(ReloadReport, Vec<Closed>), String> {
        let path = self
            .config_path
            .as_ref()
            .ok_or_else(|| "no trust config file is set".to_string())?;
        let config = TrustConfig::load(path)?;
        #[cfg(test)]
        if let Some(after_load) = lock(&self.after_load).take() {
            after_load();
        }
        super::check_canaries(&config, self.canaries.as_ref())?;
        check_credentials(&config, &self.creds, self.secret_store.as_deref())?;
        super::check_metrics_token(&config, self.metrics_on)?;
        let previous = self.config();
        if previous.intercept_https != config.intercept_https {
            return Err("changing intercept_https requires a restart".into());
        }
        let applied = self.apply_config(config)?;
        self.reconcile_oauth(&previous, &self.config());
        Ok(applied)
    }

    /// Put a checked config in force. Sessions are saved before the config
    /// is swapped, so a failed write leaves both as they were.
    fn apply_config(&self, config: TrustConfig) -> Result<(ReloadReport, Vec<Closed>), String> {
        let mut guard = lock(&self.inner);
        let inner = &mut *guard;
        let mut changed = Vec::new();
        for (id, pruned) in inner.sessions.reconcile(&config, Some(&inner.config))? {
            let session = inner.sessions.get(&id).expect("reconcile keeps sessions");
            changed.push(SessionChange {
                id,
                label: session.label.clone(),
                removed_services: pruned.services,
                removed_grants: pruned.grants.iter().map(|g| g.label()).collect(),
                limited_grants: pruned.limited.iter().map(|g| g.label()).collect(),
            });
        }
        inner.generation += 1;
        inner.mcp = Default::default();
        self.cancel_pending(inner, "service_changed", |p| p.evidence.mcp.is_some());
        inner.invalidate_secret_changes();
        if *inner.config != config {
            inner.trust_revision += 1;
            let old = Arc::clone(&inner.config);
            self.cancel_pending(inner, "config_changed", |p| {
                self.schedule.scheduled() || !p.can_carry(&old, &config)
            });
            self.schedule.forget_names();
            // Redact before publishing the new audience. Keep a status-only
            // slot for an approval whose proof may still be in flight.
            inner.history.retain_mut(|item| {
                let (Some(before), Some(after)) =
                    (old.vault(&item.vault), config.vault(&item.vault))
                else {
                    return false;
                };
                if before.approvers == after.approvers {
                    return true;
                }
                if item.previous_approvers.is_some()
                    || !matches!(
                        item.view.state,
                        ApprovalState::Approved | ApprovalState::Cancelled
                    )
                {
                    return false;
                }
                item.previous_approvers = Some(before.approvers.clone());
                item.view = ApprovalView::status_only(&item.view.id, item.view.state);
                true
            });
        }
        let config = Arc::new(config);
        inner
            .anomalies
            .reload(&inner.sessions, &inner.config, &config);
        inner.config = Arc::clone(&config);
        let sessions = &inner.sessions;
        let closed = inner.windows.close(|id, target, window| {
            sessions
                .get(id)
                .and_then(|session| target.basis(&config, session))
                .as_ref()
                != Some(&window.basis)
        });
        let report = ReloadReport {
            vaults: config
                .vaults
                .iter()
                .map(|vault| vault.name.clone())
                .collect(),
            services: config.vaults.iter().map(|vault| vault.services.len()).sum(),
            sessions_changed: changed,
            windows_closed: closed.len(),
        };
        Ok((report, closed))
    }
}
