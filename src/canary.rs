//! Decoys have no value. Only the live request path reports a hit, after
//! authentication and outside request locks. Reporting never grants access.

use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;

use crate::audit::AuditFile;
use crate::push::{Notifier, Priority, Push};
use crate::util::scrub_hex_runs;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Canary {
    Alert,
    Kill,
}

/// Only omission disables a canary. Don't echo an invalid value in a
/// startup error, the reload audit or the operator's page.
pub(crate) fn parse<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Canary>, D::Error> {
    match String::deserialize(d).as_deref() {
        Ok("alert") => Ok(Some(Canary::Alert)),
        Ok("kill") => Ok(Some(Canary::Kill)),
        _ => Err(serde::de::Error::custom("canary must be alert or kill")),
    }
}

/// The operator's idempotent pause operation, never a toggle or resume.
pub type Activate = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

pub struct Response {
    audit: Arc<AuditFile>,
    notifier: Arc<dyn Notifier>,
    activate: Option<Activate>,
}

/// Only configured names and server-issued IDs, never agent-supplied text.
pub(crate) enum Hit<'a> {
    Grant { identity: &'a str, secret: &'a str },
    Service { session: &'a str, service: &'a str },
}

impl Response {
    pub fn new(
        audit: Arc<AuditFile>,
        notifier: Arc<dyn Notifier>,
        activate: Option<Activate>,
    ) -> Self {
        Self {
            audit,
            notifier,
            activate,
        }
    }

    pub(crate) fn check(
        response: Option<&Self>,
        actions: impl Iterator<Item = Canary>,
    ) -> Result<(), String> {
        for action in actions {
            let Some(response) = response else {
                return Err("canaries require a notifier and audit log".into());
            };
            if action == Canary::Kill && response.activate.is_none() {
                return Err("canary kill requires a connected kill switch".into());
            }
        }
        Ok(())
    }

    pub(crate) fn fire(&self, action: Canary, hit: Hit<'_>) {
        let (kind, actor, target) = match hit {
            Hit::Grant { identity, secret } => ("grant", scrub_hex_runs(identity), secret),
            Hit::Service { session, service } => ("service", session.to_owned(), service),
        };
        let target = scrub_hex_runs(target);
        let switch = match action {
            Canary::Alert => "not requested",
            Canary::Kill if self.activate.as_ref().is_some_and(|pause| pause().is_ok()) => "paused",
            Canary::Kill => "pause failed",
        };
        self.notifier.send(Push {
            title: "boopie: canary triggered".into(),
            body: format!("Denied {kind} {target} for {actor}. Kill switch: {switch}."),
            priority: Priority::High,
            click: None,
        });
        let _ = self.audit.write(
            "canary",
            json!({
                "kind": kind, "actor": actor, "target": target, "action": action, "switch": switch,
            }),
        );
    }
}

#[test]
fn live_attempts_keep_request_data_out_of_process_logs() {
    // Capture the actual request paths, including the failed activation.
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--no-capture",
            "canaries_deny_whole_requests",
            "canaries_alert_on_both_live_routes",
        ])
        .output()
        .expect("run canary tests");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("2 passed"));
    for bytes in [&output.stdout, &output.stderr] {
        let log = String::from_utf8_lossy(bytes);
        assert!(scrub_hex_runs(&log) == log, "token-like output");
        for value in [
            "private-",
            "PRIVATE_ALIAS",
            "file-token",
            "my-tool",
            "value-foo",
            "value-bar",
        ] {
            assert!(!log.contains(value));
        }
    }
}
