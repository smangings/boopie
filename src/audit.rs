//! The audit log: JSON lines in `$STATE_DIRECTORY/audit.log`, never a value.
//!
//! Size rotation keeps `audit.log` plus `audit.log.1` … `audit.log.{KEEP}`,
//! each up to `MAX_BYTES`: 176 MiB in all. Refusals go through [`Throttle`].

mod chain;
mod history;
mod sink;
pub use chain::verify_command;
use chain::{Head, Repair, digest};
pub use sink::Sinks;

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::hash::Hash;
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::sync::watch;

use rustix::fs::{FlockOperation, OFlags, flock};
use serde_json::Value;
use tokio::time::{Duration, Instant};

use crate::util::{rfc3339, unix_now};

pub const AUDIT_FILE: &str = "audit.log";
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const KEEP: u32 = 10;
const MAX_LINE: usize = 1024 * 1024;

pub struct AuditFile {
    inner: Mutex<Inner>,
    _lock: File,
    initial: Head,
    changed: watch::Sender<u64>,
    readers: std::sync::Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    append_during_snapshot: std::sync::atomic::AtomicBool,
}

struct Inner {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    max_bytes: u64,
    generation: i64,
    head: Head,
    failed: u64,
    pending: Option<Repair>,
    #[cfg(test)]
    fail_after: Option<usize>,
    #[cfg(test)]
    fail_sync: bool,
}

fn log_name(n: u32) -> String {
    if n == 0 {
        AUDIT_FILE.into()
    } else {
        format!("{AUDIT_FILE}.{n}")
    }
}

// In particular, never follow a link into the credentials directory when
// reopening the disk queue. NONBLOCK keeps a substituted FIFO from hanging us.
fn regular(path: &Path, append: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .create(append)
        .append(append)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .mode(0o600)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

impl AuditFile {
    pub fn open(dir: &Path) -> Result<Self, String> {
        Self::open_with_limit(dir, MAX_BYTES)
    }

    fn open_with_limit(dir: &Path, max_bytes: u64) -> Result<Self, String> {
        let lock = regular(&dir.join("audit.lock"), true).map_err(|_| "cannot open audit.lock")?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "cannot lock audit.lock; check for another writer")?;
        let path = dir.join(AUDIT_FILE);
        let file = regular(&path, true).map_err(|_| "cannot open audit.log")?;
        let (head, start) = chain::resume(dir).map_err(|_| "cannot recover audit log")?;
        let size = file.metadata().map_err(|_| "cannot stat audit.log")?.len();
        let initial = head.clone();
        let audit = Self {
            inner: Mutex::new(Inner {
                path,
                file: Some(file),
                size,
                max_bytes,
                generation: 0,
                head,
                failed: 0,
                pending: None,
                #[cfg(test)]
                fail_after: None,
                #[cfg(test)]
                fail_sync: false,
            }),
            _lock: lock,
            initial,
            changed: watch::channel(0).0,
            readers: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
            #[cfg(test)]
            append_during_snapshot: false.into(),
        };
        if let Some(repair) = start {
            let (event, fields) = repair.fields(0);
            audit.write(event, fields)?;
        }
        Ok(audit)
    }

    pub(crate) fn health(&self) -> &'static str {
        if self.inner.lock().is_ok_and(|inner| inner.failed == 0) {
            "audit writable: yes\n"
        } else {
            "audit writable: no\n"
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_next_append(&self, after: usize) {
        self.inner.lock().expect("lock").fail_after = Some(after);
    }

    #[cfg(test)]
    pub(crate) fn fail_next_sync(&self) {
        self.inner.lock().expect("lock").fail_sync = true;
    }

    #[cfg(test)]
    pub(crate) fn stall_writes(
        &self,
        entered: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    ) {
        let _guard = self.inner.lock().expect("audit lock");
        let _ = entered.send(());
        let _ = resume.blocking_recv();
    }

    pub fn write(&self, event: &str, fields: Value) -> Result<(), String> {
        self.write_with_optional(event, fields, None).map(|_| ())
    }

    /// One ordinary append. The result says whether the optional field fit;
    /// it must never displace a field, fail the record or force rotation.
    pub(crate) fn write_with_optional(
        &self,
        event: &str,
        fields: Value,
        optional: Option<(&str, Value)>,
    ) -> Result<bool, String> {
        self.write_inner(event, fields, optional, false)
    }

    /// For authorizations that must reach local storage before disclosure.
    /// Hold the writer lock across append and sync, including any rotation.
    pub(crate) fn write_durable(&self, event: &str, fields: Value) -> Result<(), String> {
        self.write_inner(event, fields, None, true).map(|_| ())
    }

    fn write_inner(
        &self,
        event: &str,
        fields: Value,
        optional: Option<(&str, Value)>,
        durable: bool,
    ) -> Result<bool, String> {
        let mut inner = self.inner.lock().map_err(|_| "audit: lock poisoned")?;
        let was_writable = inner.failed == 0;
        let previous = inner.head.seq;
        let result = inner.recover().and_then(|()| {
            let included = inner.append(event, fields, optional)?;
            if durable {
                // A complete line may survive a failed sync. Keep its chain
                // head and report the failure through normal audit recovery.
                inner.sync()?;
            }
            Ok(included)
        });
        if result.is_err() {
            inner.file = None;
            inner.failed = inner.failed.saturating_add(1);
        }
        if was_writable != result.is_ok() {
            match &result {
                Ok(_) => eprintln!("audit writable: yes"),
                Err(e) => eprintln!("audit writable: no ({e})"),
            }
        }
        if previous != inner.head.seq {
            self.changed.send_replace(inner.head.seq);
        }
        result
    }
}

impl Inner {
    // Never advance the head on a failed write. Keep the recovery evidence
    // until its own record lands, even if that append fails or rotates too.
    fn recover(&mut self) -> Result<(), String> {
        if self.file.is_none() {
            self.file = Some(regular(&self.path, true).map_err(|_| "audit: reopen failed")?);
        }
        let file = self.file.as_mut().ok_or("audit: log not open")?;
        let meta = file.metadata().map_err(|_| "audit: stat failed")?;
        if meta.nlink() != 1 {
            return Err("audit: log replaced".into());
        }
        let len = meta.len();
        if len != self.size {
            let extra = len.saturating_sub(self.size);
            // On shrink or excessive growth only the last byte is needed.
            let count = if extra == 0 || extra > MAX_LINE as u64 {
                len.min(1)
            } else {
                extra
            };
            let mut tail = vec![0; count as usize];
            if len != 0 {
                file.read_exact_at(&mut tail, len - count)
                    .map_err(|_| "audit: cannot read tail")?;
            }
            let delimiter = len != 0 && !tail.ends_with(b"\n");
            if delimiter {
                file.write_all(b"\n")
                    .map_err(|_| "audit: cannot delimit tail")?;
            }
            self.size = len + u64::from(delimiter);
            if extra == 0 {
                eprintln!("audit: log shrank; verify against an independent copy");
                self.pending = Some(Repair::Resume("shrunk", vec![]));
            } else if extra > MAX_LINE as u64 {
                self.pending = Some(Repair::Start("unlinked"));
            } else {
                let why = if self.failed == 0 {
                    "foreign"
                } else {
                    "write_error"
                };
                let repair = self
                    .pending
                    .get_or_insert_with(|| Repair::Resume(why, vec![]));
                if let Repair::Resume(_, torn) = repair {
                    let fragments = tail.strip_suffix(b"\n").unwrap_or(&tail);
                    for part in fragments.split(|b| *b == b'\n') {
                        if torn.len() == chain::MAX_HELD {
                            *repair = Repair::Start("unlinked");
                            break;
                        }
                        torn.push(digest(part));
                    }
                }
            }
        }
        if self.failed > 0 && self.pending.is_none() {
            self.pending = Some(Repair::Resume("write_error", vec![]));
        }
        if let Some(repair) = &self.pending {
            let (event, fields) = repair.fields(self.failed);
            self.append(event, fields, None)?;
            self.pending = None;
            self.failed = 0;
        }
        Ok(())
    }

    fn append(
        &mut self,
        event: &str,
        fields: Value,
        optional: Option<(&str, Value)>,
    ) -> Result<bool, String> {
        let now = unix_now();
        let mut obj = match fields {
            Value::Object(extra) => extra,
            _ => Default::default(),
        };
        obj.insert("ts".into(), Value::String(rfc3339(now)));
        obj.insert("unix".into(), Value::from(now));
        obj.insert("event".into(), Value::String(event.to_owned()));
        let seq = self
            .head
            .seq
            .checked_add(1)
            .ok_or("audit: sequence exhausted")?;
        obj.insert("seq".into(), seq.into());
        obj.insert("prev".into(), self.head.hash.clone().into());
        let mut line = serde_json::to_vec(&obj).map_err(|_| "audit: cannot encode")?;
        if line.len() > MAX_LINE {
            return Err("audit: line too large".into());
        }
        // Decide rotation on the ordinary record alone, including its newline.
        let rotate = self.size > 0 && self.size + line.len() as u64 + 1 > self.max_bytes;
        let start = if rotate { 0 } else { self.size };
        let mut included = false;
        if let Some((key, value)) = optional
            && !obj.contains_key(key)
        {
            obj.insert(key.into(), value);
            if let Ok(candidate) = serde_json::to_vec(&obj)
                && candidate.len() <= MAX_LINE
                && candidate.len() <= line.len() + 4096
                && start + (candidate.len() as u64) < self.max_bytes
            {
                line = candidate;
                included = true;
            }
        }
        let hash = digest(&line);
        line.push(b'\n');
        if rotate {
            self.rotate()?;
        }
        let file = self.file.as_mut().ok_or("audit: log not open")?;
        #[cfg(test)]
        if let Some(after) = self.fail_after.take() {
            file.write_all(&line[..after]).expect("test partial write");
            return Err("audit: simulated write error".into());
        }
        file.write_all(&line)
            .map_err(|e| format!("audit: write failed ({})", e.kind()))?;
        self.size += line.len() as u64;
        self.head = Head { seq, hash };
        Ok(included)
    }

    fn sync(&mut self) -> Result<(), String> {
        let file = self.file.as_ref().ok_or("audit: log not open")?;
        #[cfg(test)]
        if std::mem::take(&mut self.fail_sync) {
            return Err("audit: simulated sync error".into());
        }
        file.sync_all().map_err(|_| "audit: log sync failed")?;
        // The log may have just been created or rotated. Persist its name
        // too, and refuse a stale descriptor if the path was replaced.
        let dir = self.path.parent().ok_or("audit: missing directory")?;
        File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| "audit: directory sync failed")?;
        let open = file.metadata().map_err(|_| "audit: cannot stat log")?;
        let named = self
            .path
            .symlink_metadata()
            .map_err(|_| "audit: missing log")?;
        if open.nlink() != 1
            || open.dev() != named.dev()
            || open.ino() != named.ino()
            || open.len() != self.size
        {
            return Err("audit: log changed during sync".into());
        }
        Ok(())
    }

    fn sync_file(&self) -> Result<(), String> {
        self.file
            .as_ref()
            .ok_or("audit: log not open")?
            .sync_all()
            .map_err(|_| "audit: cannot sync log".into())
    }

    fn rotate(&mut self) -> Result<(), String> {
        self.sync_file()?;
        self.file = None;
        let name = |n| self.path.with_file_name(log_name(n));
        let _ = std::fs::remove_file(name(KEEP));
        for n in (1..KEEP).rev() {
            let from = name(n);
            if from.exists() {
                std::fs::rename(&from, name(n + 1))
                    .map_err(|e| format!("audit: rotate failed ({})", e.kind()))?;
            }
        }
        std::fs::rename(&self.path, name(1))
            .map_err(|e| format!("audit: rotate failed ({})", e.kind()))?;
        self.generation += 1;
        self.size = 0;
        self.file = Some(regular(&self.path, true).map_err(|_| "audit: reopen failed")?);
        Ok(())
    }
}

/// What to do with one rate-limited audit line.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Write the line as usual.
    Write,
    /// Leave it out; it is counted for the next summary.
    Suppress,
    /// Write one summary line instead: `count` events, this one included,
    /// between `first_unix` and `last_unix`.
    Summary {
        count: u64,
        first_unix: u64,
        last_unix: u64,
    },
}

struct Slot {
    last_line: Instant,
    suppressed: u64,
    first_unix: u64,
    last_unix: u64,
}

/// A suppressed count still owed a summary line, from [`Throttle::flush`].
#[derive(Debug, PartialEq, Eq)]
pub struct Owed<K> {
    pub key: K,
    pub count: u64,
    pub first_unix: u64,
    pub last_unix: u64,
}

/// Rate limit for repeated audit lines: per key, the first line is
/// written, then at most one summary line per `period` carrying how many
/// were left out. Keys past `max_keys` share the caller's overflow key, so
/// memory stays bounded however many keys a requester makes up.
pub struct Throttle<K> {
    period: Duration,
    max_keys: usize,
    slots: HashMap<K, Slot>,
}

impl<K: Hash + Eq + Clone> Throttle<K> {
    pub fn new(period: Duration, max_keys: usize) -> Self {
        Self {
            period,
            max_keys,
            slots: HashMap::new(),
        }
    }

    /// Returns the key actually counted (`key` or `overflow`) and the verdict.
    pub fn check(&mut self, key: K, overflow: K, now: Instant, unix: u64) -> (K, Verdict) {
        let key = if self.slots.contains_key(&key) || self.slots.len() < self.max_keys {
            key
        } else {
            overflow
        };
        let v = self.check_key(&key, now, unix);
        (key, v)
    }

    fn check_key(&mut self, key: &K, now: Instant, unix: u64) -> Verdict {
        let Some(slot) = self.slots.get_mut(key) else {
            self.slots.insert(
                key.clone(),
                Slot {
                    last_line: now,
                    suppressed: 0,
                    first_unix: unix,
                    last_unix: unix,
                },
            );
            return Verdict::Write;
        };
        if now.saturating_duration_since(slot.last_line) < self.period {
            if slot.suppressed == 0 {
                slot.first_unix = unix;
            }
            slot.suppressed += 1;
            slot.last_unix = unix;
            return Verdict::Suppress;
        }
        slot.last_line = now;
        if slot.suppressed == 0 {
            return Verdict::Write;
        }
        let v = Verdict::Summary {
            count: slot.suppressed + 1,
            first_unix: slot.first_unix,
            last_unix: unix,
        };
        slot.suppressed = 0;
        v
    }

    /// Counts left out more than `period` ago and not yet summarised (the
    /// flood stopped); idle keys are forgotten.
    pub fn flush(&mut self, now: Instant) -> Vec<Owed<K>> {
        let period = self.period;
        let mut owed = Vec::new();
        self.slots.retain(|key, slot| {
            if now.saturating_duration_since(slot.last_line) < period {
                return true;
            }
            if slot.suppressed == 0 {
                return false;
            }
            owed.push(Owed {
                key: key.clone(),
                count: slot.suppressed,
                first_unix: slot.first_unix,
                last_unix: slot.last_unix,
            });
            slot.suppressed = 0;
            slot.last_line = now;
            true
        });
        owed
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::temp_dir;
    use serde_json::json;

    #[tokio::test(start_paused = true)]
    async fn throttle_writes_first_then_one_summary_per_period() {
        let mut t: Throttle<&str> = Throttle::new(Duration::from_secs(60), 2);
        let start = Instant::now();
        assert_eq!(t.check("a", "*", start, 100).1, Verdict::Write);
        for i in 1..=500u64 {
            let now = start + Duration::from_millis(i * 100);
            assert_eq!(t.check("a", "*", now, 100 + i / 10).1, Verdict::Suppress);
        }
        // Another key is not held back by the first.
        assert_eq!(t.check("b", "*", start, 100).1, Verdict::Write);
        // A minute after the first line: one summary for everything since.
        let later = start + Duration::from_secs(60);
        assert_eq!(
            t.check("a", "*", later, 160).1,
            Verdict::Summary {
                count: 501,
                first_unix: 100,
                last_unix: 160
            }
        );
        assert_eq!(t.check("a", "*", later, 160).1, Verdict::Suppress);
        // Past `max_keys`, new keys share the overflow key.
        assert_eq!(t.check("c", "*", start, 100).1, Verdict::Write);
        assert_eq!(t.check("d", "*", start, 100).1, Verdict::Suppress);
        assert_eq!(t.len(), 3);
        // The flood stops: the owed count comes out once, then the key is idle.
        let owed = t.flush(later + Duration::from_secs(60));
        assert!(owed.contains(&Owed {
            key: "a",
            count: 1,
            first_unix: 160,
            last_unix: 160
        }));
        assert!(t.flush(later + Duration::from_secs(120)).is_empty());
        assert_eq!(t.len(), 0);
        let again = later + Duration::from_secs(120);
        assert_eq!(t.check("a", "*", again, 300).1, Verdict::Write);
    }

    #[test]
    fn writes_json_lines() {
        let dir = temp_dir("audit");
        let audit = AuditFile::open(&dir).expect("opens");
        audit
            .write("request", json!({"requester": "mac"}))
            .expect("writes");
        audit
            .write("decision", json!({"by": "approver@example.com"}))
            .expect("writes");
        let text = std::fs::read_to_string(dir.join(AUDIT_FILE)).expect("reads");
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("each line is JSON"))
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["event"], "chain_start");
        assert_eq!(lines[1]["event"], "request");
        assert_eq!(lines[1]["requester"], "mac");
        assert!(lines[2]["ts"].as_str().is_some_and(|s| s.ends_with('Z')));
    }

    #[test]
    fn synced_transition_survives_rotation_and_chain_reopen() {
        let dir = temp_dir("audit-switch");
        let audit = AuditFile::open_with_limit(&dir, 1).expect("opens");
        audit
            .write_durable("kill_switch", json!({"action":"on", "revision":1}))
            .expect("sync");
        assert!(dir.join("audit.log.1").exists());
        let seq = audit.inner.lock().expect("lock").head.seq;
        drop(audit);
        let reopened = AuditFile::open(&dir).expect("reopen");
        assert_eq!(reopened.initial.seq, seq);
        let text = std::fs::read_to_string(dir.join(AUDIT_FILE)).expect("log");
        let transition: Value = serde_json::from_str(&text).expect("single line");
        assert_eq!(transition["event"], "kill_switch");
        assert_eq!(transition["revision"], 1);
    }

    #[test]
    fn optional_evidence_cannot_force_rotation_or_exceed_its_budget() {
        for (limit, bytes) in [(1024, 900), (MAX_BYTES, 4096)] {
            let dir = temp_dir("audit-optional");
            let audit = AuditFile::open_with_limit(&dir, limit).expect("open");
            let extra = Some(("optional", json!("x".repeat(bytes))));
            assert!(
                !audit
                    .write_with_optional("request", json!({"required": true}), extra)
                    .expect("append")
            );
            assert!(!dir.join(log_name(1)).exists());
            let text = std::fs::read_to_string(dir.join(AUDIT_FILE)).expect("log");
            assert_eq!(text.lines().count(), 2);
            assert!(text.contains("required"));
            assert!(!text.contains("optional"));
        }
    }

    #[test]
    fn rotates_by_size_and_keeps_a_bounded_number() {
        let dir = temp_dir("audit-rotate");
        let audit = AuditFile::open_with_limit(&dir, 200).expect("opens");
        for i in 0..40 {
            audit.write("request", json!({"n": i})).expect("writes");
        }
        assert!(dir.join("audit.log.1").exists());
        assert!(dir.join(format!("audit.log.{KEEP}")).exists());
        assert!(!dir.join(format!("audit.log.{}", KEEP + 1)).exists());
        let size = std::fs::metadata(dir.join(AUDIT_FILE)).expect("stat").len();
        assert!(size <= 200);
    }
}
