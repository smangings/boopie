//! State kept in `$STATE_DIRECTORY`: the replay set, the deny-list
//! (fingerprints and PSK names) and the pairings seen. A missing file starts empty; a file that
//! won't parse stops the broker, so a damaged deny-list can't silently empty.

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub(crate) mod backup;

pub(crate) const WINDOW_FILE: &str = "window-records.json";

/// Historical metadata, never a release authorization.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WindowRecord {
    pub fp: String,
    pub name: String,
    pub item: String,
    pub until_unix: u64,
    pub by: String,
}

pub const REPLAY_FILE: &str = "replay.json";
pub const DENY_FILE: &str = "deny-list.json";
pub const PAIRINGS_FILE: &str = "pairings.json";

/// Most request IDs remembered at once; past this, new requests are denied.
const MAX_REPLAY: usize = 50_000;
/// Newest pairing rows kept. Older ones are dropped before the file is written.
const MAX_PAIRINGS: usize = 256;
/// Longest request ID accepted (the SDK sends about 30 characters).
const MAX_REQUEST_ID: usize = 128;

fn load<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
            format!(
                "{name}: not the expected JSON shape (line {}, column {})",
                e.line(),
                e.column()
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(format!("{name}: cannot read ({})", e.kind())),
    }
}

/// Write through a temporary file and rename, so a crash leaves the old file.
fn save<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let tmp = path.with_extension("tmp");
    let bytes = serde_json::to_vec(value).map_err(|_| format!("{name}: cannot encode"))?;
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    write().map_err(|e| format!("{name}: cannot write ({})", e.kind()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayCheck {
    Fresh,
    Replayed,
    Refused(&'static str),
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayFile {
    entries: Vec<ReplayEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayEntry {
    id: String,
    seen: u64,
}

/// Request IDs seen in the last `window` seconds, persisted.
pub struct ReplaySet {
    path: PathBuf,
    window: u64,
    seen: HashMap<String, u64>,
}

impl ReplaySet {
    pub fn load(dir: &Path, window: u64) -> Result<Self, String> {
        let path = dir.join(REPLAY_FILE);
        let file: ReplayFile = load(&path)?;
        let seen = file.entries.into_iter().map(|e| (e.id, e.seen)).collect();
        Ok(Self { path, window, seen })
    }

    /// Record `id`; say whether it was already seen inside the window. Any
    /// failure to remember it refuses the request.
    pub fn check_and_insert(&mut self, id: &str, now: u64) -> ReplayCheck {
        let cutoff = now.saturating_sub(self.window);
        self.seen.retain(|_, t| *t >= cutoff);
        if id.is_empty() || id.len() > MAX_REQUEST_ID {
            return ReplayCheck::Refused("malformed request ID");
        }
        if self.seen.contains_key(id) {
            return ReplayCheck::Replayed;
        }
        if self.seen.len() >= MAX_REPLAY {
            return ReplayCheck::Refused("replay set full");
        }
        self.seen.insert(id.to_owned(), now);
        let file = ReplayFile {
            entries: self
                .seen
                .iter()
                .map(|(id, seen)| ReplayEntry {
                    id: id.clone(),
                    seen: *seen,
                })
                .collect(),
        };
        match save(&self.path, &file) {
            Ok(()) => ReplayCheck::Fresh,
            Err(_) => ReplayCheck::Refused("could not persist the replay set"),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyEntry {
    pub fp: String,
    pub added: u64,
    pub by: String,
}

/// A deny-listed PSK name: requests that decrypt under it are refused,
/// whatever fingerprint they come from.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyName {
    pub name: String,
    pub added: u64,
    pub by: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyFile {
    fingerprints: Vec<DenyEntry>,
    /// Absent in files written before PSK names were deny-listed.
    #[serde(default)]
    psk_names: Vec<DenyName>,
}

/// Fingerprints (keyed by 64-hex) and PSK names refused at once.
pub struct DenyList {
    path: PathBuf,
    entries: Vec<DenyEntry>,
    names: Vec<DenyName>,
}

impl DenyList {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(DENY_FILE);
        let file: DenyFile = load(&path)?;
        Ok(Self {
            path,
            entries: file.fingerprints,
            names: file.psk_names,
        })
    }

    pub fn contains(&self, fp_hex: &str) -> bool {
        self.entries.iter().any(|e| e.fp == fp_hex)
    }

    pub fn contains_psk(&self, name: &str) -> bool {
        self.names.iter().any(|e| e.name == name)
    }

    pub fn entries(&self) -> &[DenyEntry] {
        &self.entries
    }

    pub fn psk_names(&self) -> &[DenyName] {
        &self.names
    }

    /// Persist `entries` and `names`; only on success do they replace the
    /// list in memory, so a write failure changes nothing.
    fn commit(&mut self, entries: Vec<DenyEntry>, names: Vec<DenyName>) -> Result<(), String> {
        save(
            &self.path,
            &DenyFile {
                fingerprints: entries.clone(),
                psk_names: names.clone(),
            },
        )?;
        self.entries = entries;
        self.names = names;
        Ok(())
    }

    /// Add a fingerprint and, if given, the PSK name it proved; persist.
    /// True if either was new.
    pub fn add(
        &mut self,
        fp_hex: &str,
        psk: Option<&str>,
        by: &str,
        now: u64,
    ) -> Result<bool, String> {
        let mut entries = self.entries.clone();
        let mut names = self.names.clone();
        if !self.contains(fp_hex) {
            entries.push(DenyEntry {
                fp: fp_hex.to_owned(),
                added: now,
                by: by.to_owned(),
            });
        }
        if let Some(name) = psk.filter(|n| !self.contains_psk(n)) {
            names.push(DenyName {
                name: name.to_owned(),
                added: now,
                by: by.to_owned(),
            });
        }
        if entries.len() == self.entries.len() && names.len() == self.names.len() {
            return Ok(false);
        }
        self.commit(entries, names)?;
        Ok(true)
    }

    /// Remove a fingerprint and, if given, a PSK name; persist. True if
    /// either was listed.
    pub fn remove(&mut self, fp_hex: Option<&str>, psk: Option<&str>) -> Result<bool, String> {
        let entries: Vec<DenyEntry> = self
            .entries
            .iter()
            .filter(|e| Some(e.fp.as_str()) != fp_hex)
            .cloned()
            .collect();
        let names: Vec<DenyName> = self
            .names
            .iter()
            .filter(|e| Some(e.name.as_str()) != psk)
            .cloned()
            .collect();
        if entries.len() == self.entries.len() && names.len() == self.names.len() {
            return Ok(false);
        }
        self.commit(entries, names)?;
        Ok(true)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pairing {
    pub fp: String,
    pub name: String,
    pub first_seen: u64,
    pub last_seen: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingsFile {
    pairings: Vec<Pairing>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Observed {
    /// First proven request from this fingerprint.
    New,
    /// Known fingerprint, now using a different PSK name.
    Renamed {
        old: String,
    },
    Known,
}

/// Requesters that have proven a PSK (a request from them decrypted).
pub struct Pairings {
    path: PathBuf,
    entries: Vec<Pairing>,
}

impl Pairings {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(PAIRINGS_FILE);
        let file: PairingsFile = load(&path)?;
        let mut entries = file.pairings;
        if entries.len() > MAX_PAIRINGS {
            keep_newest(&mut entries);
            save(
                &path,
                &PairingsFile {
                    pairings: entries.clone(),
                },
            )?;
        }
        Ok(Self { path, entries })
    }

    pub fn entries(&self) -> &[Pairing] {
        &self.entries
    }

    pub fn name_of(&self, fp_hex: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|p| p.fp == fp_hex)
            .map(|p| p.name.as_str())
    }

    pub fn observe(&mut self, fp_hex: &str, name: &str, now: u64) -> Result<Observed, String> {
        let observed = match self.entries.iter_mut().find(|p| p.fp == fp_hex) {
            Some(p) if p.name == name => {
                p.last_seen = now;
                Observed::Known
            }
            Some(p) => {
                let old = std::mem::replace(&mut p.name, name.to_owned());
                p.last_seen = now;
                Observed::Renamed { old }
            }
            None => {
                while self.entries.len() >= MAX_PAIRINGS {
                    let idx = oldest_index(&self.entries);
                    self.entries.swap_remove(idx);
                }
                self.entries.push(Pairing {
                    fp: fp_hex.to_owned(),
                    name: name.to_owned(),
                    first_seen: now,
                    last_seen: now,
                });
                Observed::New
            }
        };
        save(
            &self.path,
            &PairingsFile {
                pairings: self.entries.clone(),
            },
        )?;
        Ok(observed)
    }
}

fn keep_newest(entries: &mut Vec<Pairing>) {
    entries.sort_by(|a, b| {
        b.last_seen
            .cmp(&a.last_seen)
            .then(b.first_seen.cmp(&a.first_seen))
            .then(b.fp.cmp(&a.fp))
    });
    entries.truncate(MAX_PAIRINGS);
}

fn oldest_index(entries: &[Pairing]) -> usize {
    entries
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| {
            a.last_seen
                .cmp(&b.last_seen)
                .then(a.first_seen.cmp(&b.first_seen))
                .then(a.fp.cmp(&b.fp))
        })
        .map(|(i, _)| i)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::temp_dir;

    #[test]
    fn replay_set_persists_and_expires() {
        let dir = temp_dir("replay");
        let mut set = ReplaySet::load(&dir, 86_400).expect("loads");
        assert_eq!(set.check_and_insert("req-1", 1_000), ReplayCheck::Fresh);
        assert_eq!(set.check_and_insert("req-1", 1_001), ReplayCheck::Replayed);

        let mut set = ReplaySet::load(&dir, 86_400).expect("reloads");
        assert_eq!(set.check_and_insert("req-1", 1_002), ReplayCheck::Replayed);
        assert_eq!(
            set.check_and_insert("req-1", 1_000 + 86_401),
            ReplayCheck::Fresh
        );
        assert_eq!(
            set.check_and_insert("", 1),
            ReplayCheck::Refused("malformed request ID")
        );
        let long = "x".repeat(MAX_REQUEST_ID + 1);
        assert_eq!(
            set.check_and_insert(&long, 1),
            ReplayCheck::Refused("malformed request ID")
        );
    }

    #[test]
    fn damaged_state_refuses_to_load() {
        let dir = temp_dir("damaged");
        std::fs::write(dir.join(DENY_FILE), b"{not json").expect("write");
        assert!(DenyList::load(&dir).is_err());
        std::fs::write(dir.join(REPLAY_FILE), b"[]").expect("write");
        assert!(ReplaySet::load(&dir, 10).is_err());
    }

    #[test]
    fn deny_list_persists() {
        let dir = temp_dir("deny");
        let mut list = DenyList::load(&dir).expect("loads");
        let fp = "ab".repeat(32);
        assert_eq!(
            list.add(&fp, Some("beta"), "approver@example.com", 5),
            Ok(true)
        );
        assert_eq!(
            list.add(&fp, Some("beta"), "approver@example.com", 6),
            Ok(false)
        );
        let list2 = DenyList::load(&dir).expect("reloads");
        assert!(list2.contains(&fp));
        assert!(list2.contains_psk("beta"));
        assert!(!list2.contains_psk("alpha"));
        let mut list2 = list2;
        assert_eq!(list2.remove(Some(&fp), Some("beta")), Ok(true));
        assert_eq!(list2.remove(Some(&fp), Some("beta")), Ok(false));
        let list3 = DenyList::load(&dir).expect("reloads");
        assert!(!list3.contains(&fp) && !list3.contains_psk("beta"));
    }

    #[test]
    fn deny_list_without_psk_names_still_loads() {
        // The shape written before PSK names were deny-listed.
        let dir = temp_dir("deny-old");
        let fp = "ef".repeat(32);
        let old = format!(
            r#"{{"fingerprints":[{{"fp":"{fp}","added":1,"by":"approver@example.com"}}]}}"#
        );
        std::fs::write(dir.join(DENY_FILE), old).expect("write");
        let list = DenyList::load(&dir).expect("loads");
        assert!(list.contains(&fp));
        assert!(list.psk_names().is_empty());
    }

    #[test]
    fn pairings_observe() {
        let dir = temp_dir("pairings");
        let mut p = Pairings::load(&dir).expect("loads");
        let fp = "cd".repeat(32);
        assert_eq!(p.observe(&fp, "mac", 1), Ok(Observed::New));
        assert_eq!(p.observe(&fp, "mac", 2), Ok(Observed::Known));
        assert_eq!(
            p.observe(&fp, "alpha", 3),
            Ok(Observed::Renamed { old: "mac".into() })
        );
        let p = Pairings::load(&dir).expect("reloads");
        assert_eq!(p.name_of(&fp), Some("alpha"));
        assert_eq!(p.entries()[0].first_seen, 1);
    }

    #[test]
    fn pairings_keep_the_newest_rows() {
        let dir = temp_dir("pairings-cap");
        let mut p = Pairings::load(&dir).expect("loads");
        for i in 0..(MAX_PAIRINGS + 10) {
            let fp = format!("{i:064x}");
            assert_eq!(p.observe(&fp, "mac", i as u64), Ok(Observed::New));
        }
        assert_eq!(p.entries().len(), MAX_PAIRINGS);
        assert!(p.name_of(&format!("{:064x}", 0)).is_none());
        assert!(p.name_of(&format!("{:064x}", 10)).is_some());
        let p = Pairings::load(&dir).expect("reloads");
        assert_eq!(p.entries().len(), MAX_PAIRINGS);

        let mut huge = Vec::new();
        for i in 0..(MAX_PAIRINGS + 40) {
            huge.push(format!(
                r#"{{"fp":"{i:064x}","name":"mac","first_seen":{i},"last_seen":{i}}}"#
            ));
        }
        std::fs::write(
            dir.join(PAIRINGS_FILE),
            format!(r#"{{"pairings":[{}]}}"#, huge.join(",")),
        )
        .expect("write");
        let p = Pairings::load(&dir).expect("prunes on load");
        assert_eq!(p.entries().len(), MAX_PAIRINGS);
        assert!(p.name_of(&format!("{:064x}", 0)).is_none());
        assert!(p.name_of(&format!("{:064x}", MAX_PAIRINGS + 39)).is_some());
    }
}
