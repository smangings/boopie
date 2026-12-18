//! Scheduling never supplies authority. Keep the prompt state with the live
//! request, behind the same lock as voting. Only the digest is shared.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use tokio::time::Instant;

use crate::push::{Notifier, NotifierSettings, Priority, Push, ScheduledPush, Vars};

const DAY: u64 = 86400;
const INVALID: &str = "invalid approval schedule";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default, deserialize_with = "present")]
    quiet: Option<Quiet>,
    #[serde(default, deserialize_with = "present")]
    auto_deny_seconds: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    backup: Option<Destination>,
    #[serde(default, deserialize_with = "present")]
    digest: Option<String>,
}

// An omitted rule is fine; an explicitly null rule must not silently turn off.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Quiet {
    start: String,
    end: String,
    action: Action,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Queue,
    Deny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    notifier: String,
    approver: String,
    after_seconds: u64,
}

struct Backup {
    approver: String,
    after: Duration,
    notifier: Arc<dyn Notifier>,
}

#[derive(Clone, Default)]
pub struct Schedule {
    quiet: Option<(u64, u64, Action)>,
    limit: Option<Duration>,
    backup: Option<Arc<Backup>>,
    digest: Option<Arc<Mutex<Digest>>>,
    #[cfg(test)]
    clock: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl std::fmt::Debug for Schedule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Schedule").finish_non_exhaustive()
    }
}

fn seconds(time: &str) -> Result<u64, String> {
    let [h, i, b':', m, n] = *time.as_bytes() else {
        return Err(INVALID.into());
    };
    if ![h, i, m, n].iter().all(u8::is_ascii_digit) {
        return Err(INVALID.into());
    }
    let hour = (h - b'0') * 10 + i - b'0';
    let minute = (m - b'0') * 10 + n - b'0';
    if hour > 23 || minute > 59 {
        return Err(INVALID.into());
    }
    Ok(u64::from(hour) * 3600 + u64::from(minute) * 60)
}

/// No timer owns a request or a copy of a push. A delayed primary, like a
/// backup, gets only the gated link, never a stale snapshot of the request.
#[derive(Clone, Copy)]
pub(crate) enum Prompt {
    Queued,
    Sent(Instant),
    Escalated,
}

impl Prompt {
    pub fn queued(self) -> bool {
        matches!(self, Self::Queued)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Audience {
    Primary,
    Backup,
}

/// Capture just a lookup key and the original deadline, never the waiting
/// request, notifier, credentials or a strong reference to the owner. Use the
/// owner's clock type so the guard compares the same instants as settlement.
pub(crate) fn recheck<T, D>(
    owner: &Arc<T>,
    id: &str,
    deadline: D,
    check: fn(&T, &str, D, Audience) -> bool,
) -> impl Fn(Audience) -> bool + Send + Sync + 'static
where
    T: Send + Sync + 'static,
    D: Copy + Send + Sync + 'static,
{
    let owner = Arc::downgrade(owner);
    let id = id.to_owned();
    move |audience| {
        owner
            .upgrade()
            .is_some_and(|owner| check(&owner, &id, deadline, audience))
    }
}

impl Schedule {
    pub fn from_env(
        name: &str,
        vars: &Vars,
        primary: &NotifierSettings,
        wait: Duration,
        build: impl FnOnce(&NotifierSettings) -> Result<Arc<dyn Notifier>, String>,
    ) -> Result<Self, String> {
        let raw = match std::env::var(name) {
            Ok(raw) => raw,
            Err(std::env::VarError::NotPresent) => return Ok(Self::default()),
            Err(_) => return Err(INVALID.into()),
        };
        Self::parse(&raw, vars, primary, wait, build, crate::util::unix_now())
    }

    fn parse(
        raw: &str,
        vars: &Vars,
        primary: &NotifierSettings,
        wait: Duration,
        build: impl FnOnce(&NotifierSettings) -> Result<Arc<dyn Notifier>, String>,
        now: u64,
    ) -> Result<Self, String> {
        // Serde structs also accept positional arrays (including [] for an
        // all-optional object). Require named fields at both levels. Decode
        // the original input below so duplicates are still rejected.
        let fields: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(raw).map_err(|_| INVALID)?;
        if fields.values().any(serde_json::Value::is_array) {
            return Err(INVALID.into());
        }
        let config: Config = serde_json::from_str(raw).map_err(|_| INVALID)?;
        let mut schedule = Self::default();
        if let Some(q) = config.quiet {
            let (start, end) = (seconds(&q.start)?, seconds(&q.end)?);
            if start == end {
                return Err(INVALID.into());
            }
            schedule.quiet = Some((start, end, q.action));
        }
        if let Some(limit) = config.auto_deny_seconds {
            if limit == 0 || limit > wait.as_secs() {
                return Err(INVALID.into());
            }
            schedule.limit = Some(Duration::from_secs(limit));
        }
        if primary.is_empty() && (config.digest.is_some() || config.backup.is_some()) {
            return Err("approval schedule requires a primary notifier".into());
        }
        if let Some(time) = config.digest {
            let at = seconds(&time)?;
            schedule.digest = Some(Arc::new(Mutex::new(Digest {
                next: next_after(now, at),
                ..Default::default()
            })));
        }
        if let Some(dest) = config.backup {
            let after = Duration::from_secs(dest.after_seconds);
            let approver = crate::gate::voter_key(&dest.approver).ok_or(INVALID)?;
            if after.is_zero()
                || after >= schedule.wait(wait)
                || dest.notifier.is_empty()
                || dest.notifier.contains(',')
                || dest.notifier.trim() != dest.notifier
                || primary.names().contains(&dest.notifier.as_str())
            {
                return Err(INVALID.into());
            }
            let settings = NotifierSettings::from_lookup(vars, false, |key| {
                if key == vars.list {
                    Some(dest.notifier.clone())
                } else {
                    std::env::var(key).ok()
                }
            })
            .map_err(|_| INVALID)?;
            schedule.backup = Some(Arc::new(Backup {
                approver,
                after,
                notifier: build(&settings).map_err(|_| "backup notifier unavailable")?,
            }));
        }
        Ok(schedule)
    }

    #[cfg(test)]
    pub(crate) fn test(raw: &str, now: u64, backup: Arc<dyn Notifier>) -> Self {
        let primary = NotifierSettings::from_lookup(&Vars::CONSOLE, false, |k| {
            (k == Vars::CONSOLE.list).then(|| "email".to_owned())
        })
        .expect("primary");
        let mut schedule = Self::parse(
            raw,
            &Vars::CONSOLE,
            &primary,
            Duration::from_secs(100),
            |_| Ok(backup),
            now,
        )
        .expect("schedule");
        schedule.clock = Some(Arc::new(std::sync::atomic::AtomicU64::new(now)));
        schedule
    }

    #[cfg(test)]
    pub(crate) fn set_time(&self, now: u64) {
        self.clock
            .as_ref()
            .expect("test clock")
            .store(now, std::sync::atomic::Ordering::Relaxed);
    }

    fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(clock) = &self.clock {
            return clock.load(std::sync::atomic::Ordering::Relaxed);
        }
        crate::util::unix_now()
    }

    pub fn wait(&self, original: Duration) -> Duration {
        self.limit.map_or(original, |limit| original.min(limit))
    }

    pub(crate) fn scheduled(&self) -> bool {
        self.quiet.is_some() || self.backup.is_some()
    }
    pub(crate) fn enabled(&self) -> bool {
        self.scheduled() || self.digest.is_some() || self.limit.is_some()
    }
    pub(crate) fn has_backup(&self) -> bool {
        self.backup.is_some()
    }

    fn quiet_at(&self, now: u64) -> Option<Action> {
        let (start, end, action) = self.quiet?;
        let t = now % DAY;
        let quiet = if start < end {
            (start..end).contains(&t)
        } else {
            t >= start || t < end
        };
        quiet.then_some(action)
    }

    pub(crate) fn quiet(&self) -> bool {
        self.quiet_at(self.now()).is_some()
    }

    pub(crate) fn start(&self) -> Option<Prompt> {
        match self.quiet_at(self.now()) {
            Some(Action::Deny) => None,
            Some(Action::Queue) => Some(Prompt::Queued),
            None => Some(Prompt::Sent(Instant::now())),
        }
    }

    pub(crate) fn due(&self, prompt: Prompt) -> bool {
        match prompt {
            Prompt::Queued => true,
            Prompt::Sent(at) => self
                .backup
                .as_ref()
                .is_some_and(|b| at.elapsed() >= b.after),
            Prompt::Escalated => false,
        }
    }

    pub(crate) fn permits(&self, audience: Audience, eligible: impl FnOnce(&str) -> bool) -> bool {
        !self.quiet()
            && match audience {
                Audience::Primary => true,
                Audience::Backup => self.backup.as_ref().is_some_and(|b| eligible(&b.approver)),
            }
    }

    /// Caller holds the owning lock and has revalidated policy and deadline.
    /// The worker must independently verify these facts at delivery time.
    pub(crate) fn dispatch(
        &self,
        prompt: &mut Prompt,
        primary: Option<&dyn Notifier>,
        link: String,
        eligible: impl FnOnce(&str) -> bool,
        live: impl Fn(Audience) -> bool + Send + Sync + 'static,
    ) {
        if !self.due(*prompt) || self.quiet() {
            return;
        }
        let (notifier, title, audience) = if prompt.queued() {
            *prompt = Prompt::Sent(Instant::now());
            (primary, "Approval needed", Audience::Primary)
        } else {
            let Some(backup) = &self.backup else { return };
            *prompt = Prompt::Escalated;
            if !eligible(&backup.approver) {
                return;
            }
            (
                Some(backup.notifier.as_ref()),
                "Backup approval needed",
                Audience::Backup,
            )
        };
        if let Some(notifier) = notifier {
            let push = Push {
                title: title.into(),
                body: "Open the approval page to review the request.".into(),
                priority: Priority::High,
                click: Some(link),
            };
            notifier.send_scheduled(ScheduledPush::new(push, move || live(audience)));
        }
    }

    pub(crate) fn record(&self, outcome: Outcome, display: Option<&str>) {
        let Some(digest) = &self.digest else { return };
        let mut d = digest.lock().expect("digest");
        let count = match outcome {
            Outcome::Approved => &mut d.approved,
            Outcome::Denied => &mut d.denied,
            Outcome::Expired => &mut d.expired,
        };
        *count = count.saturating_add(1);
        // Only operator-defined public labels, not arbitrary text or markup.
        if let Some(name) = display
            && (1..=40).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && (d.names.len() < 8 || d.names.contains_key(name))
        {
            let n = d.names.entry(name.to_owned()).or_default();
            *n = n.saturating_add(1);
        }
    }

    pub(crate) fn forget_names(&self) {
        if let Some(d) = &self.digest {
            d.lock().expect("digest").names.clear();
        }
    }

    pub(crate) fn digest(&self, primary: &dyn Notifier) {
        let Some(digest) = &self.digest else { return };
        let mut state = digest.lock().expect("digest");
        let now = self.now();
        if now < state.next || self.quiet_at(now).is_some() {
            return;
        }
        let next = next_after(now, state.next % DAY);
        let d = std::mem::replace(
            &mut *state,
            Digest {
                next,
                ..Default::default()
            },
        );
        drop(state);
        let mut body = format!(
            "Approved: {}. Denied: {}. Timed out: {}.",
            d.approved, d.denied, d.expired
        );
        for (name, count) in d.names {
            body.push_str(&format!("\n{name}: {count}"));
        }
        primary.send(Push {
            title: "Daily approval summary".into(),
            body,
            priority: Priority::Default,
            click: None,
        });
    }
}

fn next_after(now: u64, at: u64) -> u64 {
    let today = now - now % DAY + at;
    if today > now { today } else { today + DAY }
}

pub(crate) enum Outcome {
    Approved,
    Denied,
    Expired,
}

#[derive(Default)]
struct Digest {
    next: u64,
    approved: u64,
    denied: u64,
    expired: u64,
    names: BTreeMap<String, u64>,
}

#[cfg(test)]
mod tests;
