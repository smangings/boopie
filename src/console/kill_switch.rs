//! Both operator surfaces use the same transition. Lock order is the same as
//! reload: reload, requests, then the control directory. No network waits.

use super::{Console, Inner, OpError, Priority, Push, json, lock, record, unix_now};
use crate::admin_api::{SwitchAction, SwitchStatus};
use crate::kill_switch::UNAVAILABLE;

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

    pub(crate) fn kill_switch(
        &self,
        action: SwitchAction,
        expected: Option<u64>,
        by: &str,
    ) -> Result<SwitchStatus, OpError> {
        let _reload = lock(&self.reload_lock);
        let mut inner = lock(&self.inner);
        if expected.is_some_and(|rev| rev != inner.switch.revision) {
            return Err(OpError::invalid("stale switch form; reload the overview"));
        }
        match action {
            SwitchAction::On if !inner.switch.paused || inner.switch_failed => {
                self.pause(&mut inner, by)?;
            }
            SwitchAction::Off if inner.switch.paused => {
                self.check_switch(&inner)?;
                // Retry interrupted cleanup. Never clear the durable latch before
                // the session rename and its parent directory are on disk.
                inner
                    .sessions
                    .stop_all(unix_now())
                    .map_err(OpError::failed)?;
                self.control
                    .applied(&inner.switch)
                    .map_err(OpError::failed)?;
                let next = inner.switch.next().map_err(OpError::failed)?;
                let fields = json!({
                    "by": by, "action": "off", "revision": next.revision, "outcome": "authorized",
                });
                self.audit
                    .write("kill_switch", fields)
                    .map_err(|_| OpError::failed("cannot audit resume; still paused"))?;
                if self.control.publish(&inner.switch, &next).is_err() {
                    self.audit(
                        "kill_switch_failed",
                        json!({"by": by, "action": "off", "revision": next.revision}),
                    );
                    return Err(OpError::failed("cannot save resume; verify switch state"));
                }
                inner.switch = next;
                inner.switch_failed = false;
                self.notify_switch(
                    "Releases resumed. Old sessions remain ended.",
                    inner.switch.revision,
                );
            }
            _ => {
                self.check_switch(&inner)?;
                if inner.switch_failed {
                    return Err(OpError::failed("pause incomplete; retry kill-switch on"));
                }
            }
        }
        Ok(SwitchStatus {
            paused: inner.switch.paused,
            revision: inner.switch.revision,
            shared: inner.switch.shared,
        })
    }

    fn pause(&self, inner: &mut Inner, by: &str) -> Result<(), OpError> {
        // Even a failed write must fence this process. Do not report a durable
        // pause (or allow 'off') if the broker may still see the old state.
        inner.switch_failed = true;
        let published = if inner.switch.paused {
            self.check_switch(inner)
        } else {
            let next = inner.switch.next().map_err(OpError::failed)?;
            self.control
                .publish(&inner.switch, &next)
                .map(|()| inner.switch = next)
                .map_err(|_| {
                    OpError::failed("pause not confirmed; check storage and retry kill-switch on")
                })
        };
        inner.generation += 1;
        inner.reveals.clear();
        inner.csrf.clear();
        self.oauth.pause();
        let windows = inner.windows.close(|_, _, _| true).len();
        let waiting = inner.pending.len();
        for (_, pending) in std::mem::take(&mut inner.pending) {
            self.count_outcome(&pending, "denied");
            record(inner, &pending, "denied", None, by);
            let _ = pending.tx.send(false);
        }
        let sessions = inner.sessions.stop_all(unix_now());
        let revision = inner.switch.revision;
        let result = published.and_then(|()| {
            sessions
                .as_ref()
                .map_err(|_| OpError::failed("paused; session cleanup failed"))?;
            self.control.applied(&inner.switch).map_err(OpError::failed)
        });
        let outcome = if result.is_ok() {
            "paused"
        } else {
            "incomplete"
        };
        let audit = self.audit.write(
            "kill_switch",
            json!({
                "by": by, "action": "on", "revision": revision, "outcome": outcome,
                "sessions": sessions.ok(), "windows": windows, "waiting": waiting,
            }),
        );
        self.notify_switch(
            if result.is_ok() {
                "Releases paused."
            } else {
                "Pause incomplete. Check storage and retry."
            },
            revision,
        );
        result?;
        inner.switch_failed = false;
        audit.map_err(|_| OpError::failed("releases paused but audit failed"))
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
}
