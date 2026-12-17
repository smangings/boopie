//! Broker recovery uses the file schemas, not the live stores: loading a live
//! store may prune and rewrite it, even before a dry run has finished.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::fd::OwnedFd;

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    DENY_FILE, DenyFile, MAX_PAIRINGS, MAX_REPLAY, MAX_REQUEST_ID, PAIRINGS_FILE, PairingsFile,
    REPLAY_FILE, ReplayEntry, ReplayFile, WINDOW_FILE, WindowRecord, keep_newest,
};
use crate::config::REPLAY_WINDOW_SECS;
use crate::secret_grant::{MAX_NONCE_BYTES, NONCE_FILE, NONCE_PER_IDENTITY, NONCE_WINDOW};
use crate::secret_protocol::is_hex;
use crate::secrets::valid_name;
use crate::state_backup::{BROKER_LIMIT as MAX_BYTES, Plan, read};
use crate::util::unix_now;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrokerState {
    deny_list: DenyFile,
    pairings: PairingsFile,
    replay: ReplayFile,
    nonces: NonceFile,
    window_records: Vec<WindowRecord>,
}

impl BrokerState {
    pub(crate) fn snapshot(dir: &OwnedFd) -> Result<Self, String> {
        let files = Self {
            deny_list: read(dir, DENY_FILE, MAX_BYTES)?,
            pairings: read(dir, PAIRINGS_FILE, MAX_BYTES)?,
            replay: read(dir, REPLAY_FILE, MAX_BYTES)?,
            nonces: read(dir, NONCE_FILE, MAX_NONCE_BYTES)?,
            window_records: read(dir, WINDOW_FILE, MAX_BYTES)?,
        };
        Self::default().merge(files)
    }

    fn merge(mut self, incoming: Self) -> Result<Self, String> {
        let now = unix_now();
        self.deny_list.merge(incoming.deny_list)?;
        self.pairings.merge(incoming.pairings)?;
        self.replay.merge(incoming.replay, now)?;
        self.nonces.merge(incoming.nonces, now)?;
        self.window_records.extend(incoming.window_records);
        let mut windows = HashSet::new();
        for w in &self.window_records {
            if !is_hex(&w.fp, 64) || !valid_name(&w.name) || !crate::secrets::valid_item_id(&w.item)
            {
                return Err("invalid window record".into());
            }
        }
        self.window_records.retain(|w| {
            w.until_unix > now && windows.insert((w.fp.clone(), w.name.clone(), w.item.clone()))
        });
        Ok(self)
    }
}

impl DenyFile {
    fn merge(&mut self, incoming: Self) -> Result<(), String> {
        let mut fps = HashSet::new();
        let mut names = HashSet::new();
        self.fingerprints.extend(incoming.fingerprints);
        self.psk_names.extend(incoming.psk_names);
        for entry in &self.fingerprints {
            if !is_hex(&entry.fp, 64) {
                return Err("invalid denied fingerprint".into());
            }
        }
        for entry in &self.psk_names {
            if !valid_name(&entry.name) {
                return Err("invalid denied PSK name".into());
            }
        }
        self.fingerprints.retain(|e| fps.insert(e.fp.clone()));
        self.psk_names.retain(|e| names.insert(e.name.clone()));
        Ok(())
    }
}

impl PairingsFile {
    fn merge(&mut self, mut incoming: Self) -> Result<(), String> {
        let mut seen = HashSet::new();
        for p in &incoming.pairings {
            if !is_hex(&p.fp, 64) || !valid_name(&p.name) || !seen.insert(&p.fp) {
                return Err("invalid or duplicate pairing".into());
            }
        }
        // An old backup must not displace an existing binding, even at the cap.
        let current: HashSet<_> = self.pairings.iter().map(|p| &p.fp).collect();
        incoming.pairings.retain(|p| !current.contains(&p.fp));
        keep_newest(&mut incoming.pairings);
        let free = MAX_PAIRINGS.saturating_sub(self.pairings.len());
        self.pairings
            .extend(incoming.pairings.into_iter().take(free));
        Ok(())
    }
}

impl ReplayFile {
    fn merge(&mut self, incoming: Self, now: u64) -> Result<(), String> {
        let mut replay = BTreeMap::<String, u64>::new();
        for row in self.entries.drain(..).chain(incoming.entries) {
            if row.id.is_empty() || row.id.len() > MAX_REQUEST_ID {
                return Err("invalid replay record".into());
            }
            if row.seen >= now.saturating_sub(REPLAY_WINDOW_SECS) {
                let seen = replay.entry(row.id).or_default();
                *seen = (*seen).max(row.seen);
            }
        }
        if replay.len() > MAX_REPLAY {
            return Err("merged replay set exceeds capacity".into());
        }
        self.entries = replay
            .into_iter()
            .map(|(id, seen)| ReplayEntry { id, seen })
            .collect();
        Ok(())
    }
}

// A strict view of secret-nonces.json: the startup reader accepts legacy
// fields and can fall back to an empty set. Neither is safe for an import.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceFile {
    entries: Vec<NonceEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceEntry {
    n: String,
    t: u64,
    id: String,
}

impl NonceFile {
    fn merge(&mut self, mut incoming: Self, now: u64) -> Result<(), String> {
        incoming.entries.sort_by_key(|e| std::cmp::Reverse(e.t));
        let mut seen = BTreeMap::<String, NonceEntry>::new();
        let mut counts = HashMap::new();
        // Current records first so the per-identity cap never evicts one.
        for entry in self.entries.drain(..).chain(incoming.entries) {
            if !is_hex(&entry.n, 32) || !is_hex(&entry.id, 64) {
                return Err("invalid nonce record".into());
            }
            if entry.t < now.saturating_sub(NONCE_WINDOW) {
                continue;
            }
            if let Some(prev) = seen.get_mut(&entry.n) {
                if prev.id != entry.id {
                    return Err("conflicting nonce identities".into());
                }
                prev.t = prev.t.max(entry.t);
                continue;
            }
            let count = counts.entry(entry.id.clone()).or_insert(0);
            *count += 1;
            if *count <= NONCE_PER_IDENTITY {
                seen.insert(entry.n.clone(), entry);
            }
        }
        self.entries = seen.into_values().collect();
        Ok(())
    }
}

impl BrokerState {
    pub(crate) fn restore(self, dir: &OwnedFd) -> Result<Plan, String> {
        let merged = Self::snapshot(dir)?.merge(self)?;
        let mut plan = Plan::default();
        plan.summary = json!({
            "denied_fingerprints": merged.deny_list.fingerprints.len(),
            "denied_names": merged.deny_list.psk_names.len(),
            "pairings": merged.pairings.pairings.len(),
            "replay": merged.replay.entries.len(), "nonces": merged.nonces.entries.len(),
            "window_records": merged.window_records.len(), "open_windows": 0,
        });
        plan.stage(DENY_FILE, &merged.deny_list, MAX_BYTES)?;
        plan.stage(REPLAY_FILE, &merged.replay, MAX_BYTES)?;
        plan.stage(NONCE_FILE, &merged.nonces, MAX_NONCE_BYTES)?;
        plan.stage(PAIRINGS_FILE, &merged.pairings, MAX_BYTES)?;
        plan.stage(WINDOW_FILE, &merged.window_records, MAX_BYTES)?;
        Ok(plan)
    }
}
