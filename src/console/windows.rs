//! Approval windows: **Approve for N minutes** on the approval page.
//!
//! A window is keyed by session and [`Target`] (a service and one of its
//! tools, or the whole service when it has no tools). While it is open, a
//! call from that session to that target that would wait for approval
//! because of a permission is sent without asking. Block, never, rate limits
//! and approval rules still apply, as they do after any approval. Windows
//! live in memory only and end with the process, as the broker's do.

use std::collections::HashMap;
use std::time::Instant;

use super::policy::Target;

/// The longest window the page and the CLI open, in minutes.
pub const MAX_MINUTES: u32 = 120;

#[derive(Clone, Debug)]
pub struct Window {
    pub approval: String,
    pub basis: String,
    pub until: Instant,
    pub until_unix: u64,
    pub opened_unix: u64,
    pub by: String,
}

/// A window that was closed, for the audit log.
pub struct Closed {
    pub session: String,
    pub target: Target,
    pub window: Window,
}

#[derive(Default)]
pub struct Windows {
    open: HashMap<(String, Target), Window>,
}

impl Windows {
    /// Open, or replace, the window for this session and target.
    pub fn open(&mut self, session: &str, target: Target, window: Window) -> Option<Closed> {
        self.open
            .insert((session.to_string(), target.clone()), window)
            .map(|window| Closed {
                session: session.to_owned(),
                target,
                window,
            })
    }

    /// The window that covers a call now, if one is open.
    pub fn covering(
        &self,
        session: &str,
        target: &Target,
        basis: &str,
        now: Instant,
    ) -> Option<&Window> {
        self.open
            .get(&(session.to_string(), target.clone()))
            .filter(|window| window.until > now && window.basis == basis)
    }

    /// Close every window `pick` chooses.
    pub fn close(&mut self, mut pick: impl FnMut(&str, &Target, &Window) -> bool) -> Vec<Closed> {
        let mut closed = Vec::new();
        self.open.retain(|(session, target), window| {
            if pick(session, target, window) {
                closed.push(Closed {
                    session: session.clone(),
                    target: target.clone(),
                    window: window.clone(),
                });
                false
            } else {
                true
            }
        });
        closed.sort_by(|a, b| (&a.session, &a.target).cmp(&(&b.session, &b.target)));
        closed
    }

    /// Tests: let every window run out now.
    #[cfg(test)]
    pub fn end_all_now(&mut self) {
        let now = Instant::now();
        for window in self.open.values_mut() {
            window.until = now;
        }
    }

    /// Every open window, the one that ends first first.
    pub fn list(&self) -> Vec<(String, Target, Window)> {
        let mut all: Vec<_> = self
            .open
            .iter()
            .map(|((session, target), window)| (session.clone(), target.clone(), window.clone()))
            .collect();
        all.sort_by(|a, b| (a.2.until_unix, &a.0, &a.1).cmp(&(b.2.until_unix, &b.0, &b.1)));
        all
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn target(service: &str, tool: Option<&str>) -> Target {
        Target {
            service: service.into(),
            tool: tool.map(str::to_string),
        }
    }

    fn window(until: Instant) -> Window {
        Window {
            approval: "test".into(),
            basis: "original".into(),
            until,
            until_unix: 2_000,
            opened_unix: 1_000,
            by: "a@example.com".into(),
        }
    }

    #[test]
    fn a_window_covers_only_its_session_and_target_until_it_ends() {
        let now = Instant::now();
        let mut windows = Windows::default();
        windows.open(
            "s1",
            target("api", Some("write")),
            window(now + Duration::from_secs(60)),
        );
        assert!(
            windows
                .covering("s1", &target("api", Some("write")), "original", now)
                .is_some()
        );
        assert!(
            windows
                .covering("s1", &target("api", Some("write")), "changed", now)
                .is_none()
        );
        assert!(
            windows
                .covering("s2", &target("api", Some("write")), "original", now)
                .is_none()
        );
        assert!(
            windows
                .covering("s1", &target("api", Some("read")), "original", now)
                .is_none()
        );
        assert!(
            windows
                .covering("s1", &target("api", None), "original", now)
                .is_none()
        );
        assert!(
            windows
                .covering(
                    "s1",
                    &target("api", Some("write")),
                    "original",
                    now + Duration::from_secs(60)
                )
                .is_none()
        );
        let closed = windows.close(|session, _, _| session == "s1");
        assert_eq!(closed.len(), 1);
        assert!(windows.list().is_empty());
    }
}
