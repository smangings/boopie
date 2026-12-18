use serde_json::json;

use super::accounting::Alert;
use super::{Charge, Meter};
use crate::console::{Console, ForwardNow, Inner, Priority, Push, lock};

/// Created only for the final send. No lock spans credential or upstream I/O.
/// The durable pending state is the fallback even if the process dies before
/// Drop can account for a truncated, failed or cancelled response.
pub(in crate::console) struct Reservation<'a> {
    console: &'a Console,
    call: &'a ForwardNow,
    meter: Meter,
    personal: bool,
    settled: bool,
}

impl<'a> Reservation<'a> {
    pub(in crate::console) fn reserve(
        console: &'a Console,
        inner: &mut Inner,
        call: &'a ForwardNow,
        meter: Meter,
        still_allowed: impl FnOnce(&Inner) -> bool,
    ) -> Option<Self> {
        let personal = inner.sessions.reserve_spend(call, meter).ok()?;
        // Sync may have outlived a session, credential or approval window.
        if !still_allowed(inner) {
            let _ = inner
                .sessions
                .settle_spend(call, meter, personal, Some(Charge::ZERO));
            return None;
        }
        Some(Self {
            console,
            call,
            meter,
            personal,
            settled: false,
        })
    }

    /// Revocation before polling or a definitive connection failure.
    pub(in crate::console) fn cancel_unsent(mut self) {
        self.settle(Some(Charge::ZERO));
    }

    pub(in crate::console) fn finish(mut self, bytes: &[u8]) -> bool {
        let charge = self.meter.charge(bytes);
        self.settle(charge)
    }

    fn settle(&mut self, charge: Option<Charge>) -> bool {
        self.settled = true;
        let c = self.console;
        let id = &self.call.session_id;
        let vault = &self.call.vault;
        let service = &self.call.injection.service;
        let mut inner = lock(&c.inner);
        let Ok(outcome) = inner
            .sessions
            .settle_spend(self.call, self.meter, self.personal, charge)
        else {
            drop(inner);
            c.audit(
                "spend_save_failed",
                json!({"session": id, "vault": vault, "service": service}),
            );
            return false;
        };
        let closed = if outcome.stopped {
            c.close_session_access(&mut inner, id)
        } else {
            Vec::new()
        };
        let blocked = matches!(outcome.shared, Some(Alert::Cap | Alert::Unknown));
        if blocked || outcome.stopped {
            c.cancel_pending(&mut inner, "spend", |p| {
                (outcome.stopped && p.session_id == *id)
                    || (blocked && p.vault == *vault && p.service == *service)
            });
        }
        drop(inner);
        if outcome.stopped {
            c.audit("session_end", json!({"id": id, "by": "spend"}));
            c.audit_closed(&closed, "window_revoke", "spend", "session_end");
        }
        // A revoked machine session can disappear while the response is
        // in flight. Missing usage is still an error even with no row left.
        let mut known = charge.is_some();
        for (scope, alert) in [("session", outcome.session), ("service", outcome.shared)] {
            let Some(alert) = alert else { continue };
            let (reason, message) = match alert {
                Alert::Warning => ("warning", "reached 80%"),
                Alert::Cap => ("cap", "reached its cap"),
                Alert::Unknown => {
                    known = false;
                    ("unknown", "blocked: usage unknown")
                }
            };
            c.audit(
                "spend_alert",
                json!({
                    "session": id, "vault": vault, "service": service,
                    "scope": scope, "reason": reason,
                }),
            );
            c.enqueue_spend(Push {
                title: "boopie: spend limit".into(),
                body: format!(
                    "{scope} budget {message}: session {id}, vault {vault}, service {service}"
                ),
                priority: Priority::High,
                click: None,
            });
        }
        known
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.settle(None);
        }
    }
}
