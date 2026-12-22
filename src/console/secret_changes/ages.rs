//! Advisory metadata only. Neither the page nor housekeeping contacts the store.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{Console, Priority, Push, SecretAction, Summary, Writes, lock};
use crate::gate::voter_key;
use crate::safe_file::{self, ReadFile};
use crate::secrets::Entries;
use crate::util::unix_now;

const FILE: &str = "secret-ages.json";
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const DAY: u64 = 86_400;

pub(super) fn limits<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<BTreeMap<String, u16>, D::Error> {
    let mut limits = BTreeMap::new();
    for (name, days) in Entries::<u16>::deserialize(de)?.0 {
        if !(1..=3650).contains(&days) || limits.insert(name, days).is_some() {
            return Err(serde::de::Error::custom("invalid writer age limit"));
        }
    }
    Ok(limits)
}

#[derive(serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    changed: u64,
    reminded: bool,
}

impl Stamp {
    fn days(&self, now: u64) -> Option<u64> {
        let elapsed = now.checked_sub(self.changed)?;
        (self.changed != 0).then_some(elapsed / DAY)
    }
}

pub(super) struct Ages {
    state: PathBuf,
    stamps: BTreeMap<String, Stamp>,
    dirty: bool,
    load_failed: bool,
}

impl Ages {
    pub(super) fn new(state: &Path) -> Self {
        Self {
            state: state.into(),
            stamps: BTreeMap::new(),
            dirty: false,
            load_failed: false,
        }
    }

    fn read(&self) -> Result<BTreeMap<String, Stamp>, ()> {
        let bytes = match safe_file::read_path(&self.state.join(FILE), MAX_BYTES).map_err(|_| ())? {
            ReadFile::Missing => return Ok(BTreeMap::new()),
            ReadFile::Skip(_) => return Err(()),
            ReadFile::Bytes(bytes) => bytes,
        };
        // Derived structs also accept positional arrays. Insist on named fields.
        #[derive(Deserialize)]
        struct Record(#[serde(deserialize_with = "crate::console::config::object")] Stamp);
        let Entries(entries) = serde_json::from_slice::<Entries<Record>>(&bytes).map_err(|_| ())?;
        let mut stamps = BTreeMap::new();
        for (key, Record(stamp)) in entries {
            if stamps.insert(key, stamp).is_some() {
                return Err(());
            }
        }
        Ok(stamps)
    }

    fn persist(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec(&self.stamps).map_err(|_| "invalid ages")?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err("too many ages".into());
        }
        let dir = safe_file::open_dir(&self.state)?;
        safe_file::require_private_dir(&dir)?;
        safe_file::write_in_dir(&dir, FILE, &bytes)
    }

    fn save(&mut self) {
        // A partial in-memory map must never replace unreadable history.
        if self.load_failed {
            return;
        }
        let failed = self.persist().is_err();
        match (self.dirty, failed) {
            (false, true) => {
                eprintln!("boopie: cannot save secret-ages.json; retrying metadata only")
            }
            (true, false) => eprintln!("boopie: secret-ages.json saved"),
            _ => {}
        }
        self.dirty = failed;
    }
}

impl Writes {
    pub(super) fn load_ages(&self) {
        let mut ages = lock(&self.ages);
        ages.stamps.clear();
        let Ok(mut saved) = ages.read() else {
            ages.load_failed = true;
            eprintln!(
                "boopie: cannot load secret-ages.json; ages unknown, changes in memory only until restart"
            );
            return;
        };
        ages.load_failed = false;
        // Keep only current targets: the 64 KiB writer configuration also
        // bounds the number of records after repeated scope changes.
        let now = unix_now();
        for (rule, writer) in self.scopes.values() {
            for name in &rule.names {
                let key = writer.age_key(name);
                if let Some(stamp) = saved.remove(&key)
                    && stamp.days(now).is_some()
                {
                    ages.stamps.insert(key, stamp);
                }
            }
        }
    }
}

pub(in crate::console) struct Age<'a> {
    pub name: &'a str,
    pub days: Option<u64>,
    pub limit: Option<u16>,
}

impl Console {
    pub(super) fn record_secret_change(&self, change: &Summary) {
        let (_, writer) = &self.writes.scopes[&change.scope];
        let key = writer.age_key(&change.name);
        let mut ages = lock(&self.writes.ages);
        match change.action {
            SecretAction::Set | SecretAction::Rotate => {
                ages.stamps.insert(
                    key,
                    Stamp {
                        changed: unix_now(),
                        reminded: false,
                    },
                );
            }
            SecretAction::Delete => {
                ages.stamps.remove(&key);
            }
        }
        ages.save();
    }

    pub(in crate::console) fn writable_scopes(
        &self,
        email: &str,
    ) -> impl Iterator<Item = (&str, Vec<Age<'_>>)> {
        let key = voter_key(email);
        let now = unix_now();
        self.writes
            .scopes
            .values()
            .filter_map(move |(rule, writer)| {
                if !rule.permits(key.as_ref()?) {
                    return None;
                }
                let ages = lock(&self.writes.ages);
                let rows = rule
                    .names
                    .iter()
                    .map(|name| Age {
                        name,
                        days: ages
                            .stamps
                            .get(&writer.age_key(name))
                            .and_then(|s| s.days(now)),
                        limit: rule.max_age_days.get(name).copied(),
                    })
                    .collect();
                Some((rule.scope.as_str(), rows))
            })
    }

    pub(in crate::console) fn remind_secret_ages(&self, now: u64) {
        let mut ages = lock(&self.writes.ages);
        let mut due = false;
        if let Some(notifier) = &self.notifier {
            for (rule, writer) in self.writes.scopes.values() {
                for (name, limit) in &rule.max_age_days {
                    if let Some(stamp) = ages.stamps.get_mut(&writer.age_key(name))
                        && !stamp.reminded
                        && stamp
                            .days(now)
                            .is_some_and(|days| days >= u64::from(*limit))
                    {
                        stamp.reminded = true;
                        due = true;
                    }
                }
            }
            if due {
                // Nonblocking, best-effort enqueue, not a delivery receipt.
                notifier.send(Push {
                    title: "boopie: secret rotation due".into(),
                    body: "Review secret ages on the console.".into(),
                    click: Some(format!("{}/", self.origin)),
                    priority: Priority::Default,
                });
            }
        }
        if due || ages.dirty {
            ages.save();
        }
    }
}
