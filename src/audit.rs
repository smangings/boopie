//! The audit log: JSON lines in `$STATE_DIRECTORY/audit.log`, never a value.
//!
//! Size rotation keeps `audit.log` plus `audit.log.1` … `audit.log.{KEEP}`,
//! each up to `MAX_BYTES`: 176 MiB in all. Refusals go through [`Throttle`].

mod chain;
mod sink;
pub use chain::verify_command;
use chain::{Head, digest};
pub use sink::Sinks;

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::hash::Hash;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::sync::watch;

use rustix::fs::{FlockOperation, OFlags, flock};
use serde_json::{Value, json};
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
}

struct Inner {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    max_bytes: u64,
    head: Head,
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
                head,
            }),
            _lock: lock,
            initial,
            changed: watch::channel(0).0,
        };
        if let Some(why) = start {
            audit.write("chain_start", json!({"why": why}))?;
        }
        Ok(audit)
    }

    /// Append one line: `{"ts": …, "unix": …, "event": …, …fields}`.
    pub fn write(&self, event: &str, fields: Value) -> Result<(), String> {
        let now = unix_now();
        let mut obj = match fields {
            Value::Object(extra) => extra,
            _ => Default::default(),
        };
        obj.insert("ts".into(), Value::String(rfc3339(now)));
        obj.insert("unix".into(), Value::from(now));
        obj.insert("event".into(), Value::String(event.to_owned()));
        let mut inner = self.inner.lock().map_err(|_| "audit: lock poisoned")?;
        let seq = inner
            .head
            .seq
            .checked_add(1)
            .ok_or("audit: sequence exhausted")?;
        obj.insert("seq".into(), seq.into());
        obj.insert("prev".into(), inner.head.hash.clone().into());
        let mut line = serde_json::to_vec(&obj).map_err(|_| "audit: cannot encode")?;
        if line.len() > MAX_LINE {
            return Err("audit: line too large".into());
        }
        let hash = digest(&line);
        line.push(b'\n');
        if inner.size + line.len() as u64 > inner.max_bytes && inner.size > 0 {
            inner.rotate()?;
        }
        let file = match inner.file.as_mut() {
            Some(f) => f,
            None => return Err("audit: log not open".into()),
        };
        if let Err(e) = file.write_all(&line) {
            // Don't concatenate another record onto a possible partial write.
            // Reopening will delimit and recover the torn tail.
            inner.file = None;
            return Err(format!("audit: write failed ({})", e.kind()));
        }
        inner.size += line.len() as u64;
        inner.head = Head { seq, hash };
        self.changed.send_replace(seq);
        Ok(())
    }
}

impl Inner {
    fn rotate(&mut self) -> Result<(), String> {
        self.file = None;
        let name = |n: u32| -> PathBuf {
            let mut p = self.path.clone().into_os_string();
            p.push(format!(".{n}"));
            PathBuf::from(p)
        };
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
        self.file = Some(regular(&self.path, true).map_err(|_| "audit: reopen failed")?);
        self.size = 0;
        Ok(())
    }
}

/// What to do with one refusal line.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Write the line as usual.
    Write,
    /// Leave it out; it is counted for the next summary.
    Suppress,
    /// Write one summary line instead: `count` refusals, this one included,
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

/// Rate limit for repeated refusal lines: per key, the first line is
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
