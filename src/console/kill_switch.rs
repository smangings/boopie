//! Both operator surfaces use the same transition. Lock order is the same as
//! reload: reload, requests, then the control directory. Only the transition
//! serializer survives the async drain; status and cancellation remain usable.

use std::time::Duration;

use super::{Console, Inner, OpError, Priority, Push, json, lock, unix_now};
use crate::admin_api::{SwitchAction, SwitchStatus};
use crate::kill_switch::UNAVAILABLE;

pub(super) const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const INCOMPLETE: &str =
    "Pause incomplete. Protection is unconfirmed; isolate the broker and retry pause.";

impl Console {
    fn check_switch(&self, inner: &Inner) -> Result<(), OpError> {
        if !self.control.read().is_ok_and(|(_, s)| s == inner.switch) {
            return Err(OpError::failed(UNAVAILABLE));
        }
        Ok(())
    }

    pub(super) fn require_running(&self, inner: &Inner) -> Result<(), OpError> {
        if inner.switch_failed || inner.switch.paused {
            return Err(OpError::invalid("releases paused"));
        }
        self.check_switch(inner)
    }

    pub(super) fn switch_status(&self) -> Result<SwitchStatus, OpError> {
        let inner = lock(&self.inner);
        if inner.switch_failed {
            return Err(OpError::failed(INCOMPLETE));
        }
        self.check_switch(&inner)?;
        Ok(Self::snapshot(&inner))
    }

    fn snapshot(inner: &Inner) -> SwitchStatus {
        SwitchStatus {
            paused: inner.switch.paused,
            revision: inner.switch.revision,
            shared: inner.switch.shared,
        }
    }

    /// Finish an externally requested pause. Admission is already closed by
    /// the missing receipt. A racing operator transition takes precedence.
    pub async fn reconcile_pause(&self) {
        let revision = {
            let inner = lock(&self.inner);
            if inner.switch.paused || inner.switch_failed {
                return;
            }
            let Ok((_, state)) = self.control.read() else {
                return;
            };
            if !state.paused || !state.incomplete {
                return;
            }
            inner.switch.revision
        };
        let _ = self
            .kill_switch(SwitchAction::On, Some(revision), "control")
            .await;
    }

    pub(crate) async fn kill_switch(
        &self,
        action: SwitchAction,
        expected: Option<u64>,
        by: &str,
    ) -> Result<SwitchStatus, OpError> {
        if action == SwitchAction::Status {
            return self.switch_status();
        }
        // In particular, never queue a resume behind a still draining pause.
        let _transition = self
            .transition
            .try_lock()
            .map_err(|_| OpError::invalid("switch transition in progress"))?;
        let drain = {
            let _reload = lock(&self.reload_lock);
            let mut inner = lock(&self.inner);
            if expected.is_some_and(|rev| rev != inner.switch.revision) {
                return Err(OpError::invalid("stale switch form; reload the overview"));
            }
            match action {
                SwitchAction::On
                    if !inner.switch.paused
                        || inner.switch_failed
                        || self.check_switch(&inner).is_err() =>
                {
                    self.begin_pause(&mut inner, by)
                }
                SwitchAction::Off if inner.switch_failed => {
                    return Err(OpError::failed(INCOMPLETE));
                }
                SwitchAction::Off if inner.switch.paused => {
                    self.resume(&mut inner, by)?;
                    return Ok(Self::snapshot(&inner));
                }
                _ => {
                    self.check_switch(&inner)?;
                    return Ok(Self::snapshot(&inner));
                }
            }
        };
        let (dispatches, mut fields, cleanup) = drain;
        {
            // Admission is closed. Every registered send owns one receiver;
            // dropping the future also drops its receiver. No mutex is needed
            // to finish a request. Cancellation here leaves no pause receipt.
            let drained = tokio::time::timeout(DRAIN_TIMEOUT, dispatches.closed())
                .await
                .is_ok();
            let mut inner = lock(&self.inner);
            let revision = inner.switch.revision;
            let complete = drained && cleanup;
            if !complete {
                fields["outcome"] = json!("incomplete");
            }
            let logged = self.audit.write_durable("kill_switch", fields).is_ok();
            if !complete || !logged || self.control.complete_pause(&mut inner.switch).is_err() {
                self.notify_switch(INCOMPLETE, revision);
                return Err(OpError::failed(INCOMPLETE));
            }
            inner.switch_failed = false;
            self.notify_switch("Releases paused.", revision);
            Ok(Self::snapshot(&inner))
        }
    }

    fn resume(&self, inner: &mut Inner, by: &str) -> Result<(), OpError> {
        self.check_switch(inner)?;
        if inner.dispatches.receiver_count() != 0 {
            return Err(OpError::failed(INCOMPLETE));
        }
        let revision = inner
            .switch
            .revision
            .checked_add(1)
            .ok_or_else(|| OpError::failed(UNAVAILABLE))?;
        let fields =
            json!({ "by": by, "action": "off", "revision": revision, "outcome": "authorized" });
        self.audit
            .write_durable("kill_switch", fields)
            .map_err(|_| OpError::failed("cannot audit resume; still paused"))?;
        if self.control.resume(&mut inner.switch).is_err() {
            inner.switch_failed = true;
            self.audit(
                "kill_switch_failed",
                json!({"by": by, "action": "off", "revision": revision}),
            );
            return Err(OpError::failed(
                "cannot save resume; retry pause before resuming",
            ));
        }
        inner.dispatches = tokio::sync::watch::channel(()).0;
        self.notify_switch("Releases resumed. Old sessions remain ended.", revision);
        Ok(())
    }

    fn begin_pause(
        &self,
        inner: &mut Inner,
        by: &str,
    ) -> (tokio::sync::watch::Sender<()>, serde_json::Value, bool) {
        let recovery = inner.switch_failed;
        inner.switch_failed = true;
        let durable = self.control.begin_pause(&mut inner.switch).is_ok();
        inner.generation += 1;
        inner.mcp = Default::default();
        inner.reveals.clear();
        inner.csrf.clear();
        inner.invalidate_secret_changes();
        self.oauth.pause();
        inner.ssh_windows.close(|_, _, _, _| true);
        let closed = inner.windows.close(|_, _, _| true);
        self.audit_closed(&closed, "window_revoke", by, "kill_switch");
        let windows = closed.len();
        let waiting = inner.pending.len();
        self.cancel_pending(inner, "kill_switch", |_| true);
        self.cancel_connections(&mut inner.connections);
        let sessions = inner.sessions.stop_all(unix_now()).ok();
        let fields = json!({
            "by": by, "action": "on", "revision": inner.switch.revision,
            "outcome": if recovery { "recovered" } else { "paused" },
            "sessions": sessions, "windows": windows, "waiting": waiting,
        });
        (
            inner.dispatches.clone(),
            fields,
            durable && sessions.is_some(),
        )
    }

    fn notify_switch(&self, body: &str, revision: u64) {
        if let Some(notifier) = &self.notifier {
            notifier.send(Push {
                title: "boopie: kill switch".into(),
                body: format!("{body} Revision {revision}."),
                priority: Priority::High,
                click: None,
            });
        }
    }

    #[cfg(test)]
    pub(super) fn intercept_dispatch(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (ready, registered) = tokio::sync::oneshot::channel();
        let (resume, wait) = tokio::sync::oneshot::channel();
        *lock(&self.before_dispatch) = Some((ready, wait));
        (registered, resume)
    }

    #[cfg(test)]
    pub(super) async fn before_dispatch(&self) {
        let barrier = lock(&self.before_dispatch).take();
        if let Some((ready, resume)) = barrier {
            let _ = ready.send(());
            let _ = resume.await;
        }
    }
}
