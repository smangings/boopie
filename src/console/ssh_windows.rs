//! Approval windows for SSH logins and git signatures.
//!
//! A window covers one session, one key, and one target: the host key and
//! login user, or the repository. Windows live in memory and end with the
//! process. They never skip the kill switch, a policy change, a passkey, or
//! two-person approval.

use std::collections::HashMap;
use std::time::Instant;

use super::windows::Window;

/// What a window covers besides the session and key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum SshWindowTarget {
    Login { host_fingerprint: String, user: String },
    Git { repo: String },
}

#[derive(Default)]
pub(super) struct SshWindows {
    open: HashMap<(String, String, SshWindowTarget), Window>,
}

impl SshWindows {
    pub(super) fn open(
        &mut self,
        session: &str,
        key: &str,
        target: SshWindowTarget,
        window: Window,
    ) -> Option<Window> {
        self.open
            .insert((session.to_string(), key.to_string(), target), window)
    }

    pub(super) fn covering(
        &self,
        session: &str,
        key: &str,
        target: &SshWindowTarget,
        basis: &str,
        now: Instant,
    ) -> Option<&Window> {
        self.open
            .get(&(session.to_string(), key.to_string(), target.clone()))
            .filter(|window| window.until > now && window.basis == basis)
    }

    pub(super) fn close(
        &mut self,
        mut pick: impl FnMut(&str, &str, &SshWindowTarget, &Window) -> bool,
    ) -> Vec<(String, String, SshWindowTarget, Window)> {
        let mut closed = Vec::new();
        self.open.retain(|(session, key, target), window| {
            if pick(session, key, target, window) {
                closed.push((session.clone(), key.clone(), target.clone(), window.clone()));
                false
            } else {
                true
            }
        });
        closed
    }

    pub(super) fn list(&self) -> Vec<(String, String, SshWindowTarget, Window)> {
        let mut all: Vec<_> = self
            .open
            .iter()
            .map(|((session, key, target), window)| {
                (session.clone(), key.clone(), target.clone(), window.clone())
            })
            .collect();
        all.sort_by_key(|a| a.3.until_unix);
        all
    }
}
