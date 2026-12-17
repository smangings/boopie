//! Each sink has one consumer and a durable cursor, not a second log or an
//! unbounded channel. The writer publishes only a wake-up. Never hold its
//! mutex during a scan, checkpoint, or network operation.
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::watch;
use tokio::task::spawn_blocking;

use super::chain::{self, Entry, Head, Record};
use super::{AuditFile, KEEP, MAX_LINE, digest, log_name, regular};
use crate::safe_file::{self, ReadFile};

mod otlp;
mod syslog;
#[cfg(test)]
mod tests;

const BATCH: usize = 100;

struct Line {
    raw: String,
    record: Record,
}

// Never keep a provider error: even its Display may contain a URL or header.
#[derive(Debug, PartialEq, Eq)]
enum SinkError {
    Connect,
    Tls,
    Timeout,
    Status(u16),
    Response,
    Queue,
}

impl std::fmt::Display for SinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect => f.write_str("connect"),
            Self::Tls => f.write_str("tls"),
            Self::Timeout => f.write_str("timeout"),
            Self::Status(code) => write!(f, "status {code}"),
            Self::Response => f.write_str("response"),
            Self::Queue => f.write_str("queue"),
        }
    }
}

#[async_trait]
trait AuditSink: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn send(&self, lines: &[Line]) -> Result<(), SinkError>;
}

#[derive(Default)]
pub struct Sinks(Vec<Box<dyn AuditSink>>);

impl Sinks {
    pub fn broker(creds: &Path) -> Result<Self, String> {
        Self::from_env("aac-broker", "AAC_BROKER", creds)
    }

    pub fn console(creds: &Path) -> Result<Self, String> {
        Self::from_env("boopie", "BOOPIE", creds)
    }

    fn from_env(app: &'static str, prefix: &str, creds: &Path) -> Result<Self, String> {
        let setting = |suffix: &str| {
            let name = format!("{prefix}_AUDIT_{suffix}");
            match std::env::var(&name) {
                Err(std::env::VarError::NotPresent) => Ok(None),
                Ok(s) if !s.is_empty() => Ok(Some(s)),
                _ => Err(format!("{name}: expected a nonempty UTF-8 value")),
            }
        };
        Self::configure(
            app,
            creds,
            setting("SYSLOG")?.as_deref(),
            setting("SYSLOG_CA")?.as_deref(),
            setting("OTLP_URL")?.as_deref(),
        )
    }

    pub(crate) fn configure(
        app: &'static str,
        creds: &Path,
        syslog: Option<&str>,
        ca: Option<&str>,
        otlp: Option<&str>,
    ) -> Result<Self, String> {
        let mut sinks = Self::default();
        if let Some(addr) = syslog {
            sinks.0.push(Box::new(syslog::Syslog::new(app, addr, ca)?));
        } else if ca.is_some() {
            return Err("audit syslog: CA requires a TLS destination".into());
        }
        if let Some(url) = otlp {
            sinks.0.push(Box::new(otlp::Otlp::new(app, creds, url)?));
        }
        Ok(sinks)
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.0.iter().map(|s| s.kind()).collect()
    }

    pub fn start(self, log: &Arc<AuditFile>) -> Result<(), String> {
        for sink in self.0 {
            let worker = Worker::new(log, sink)?;
            tokio::spawn(worker.run());
        }
        Ok(())
    }
}

struct Checkpoint {
    dir: OwnedFd,
    name: String,
}

impl Checkpoint {
    fn save(&self, head: &Head) -> Result<(), SinkError> {
        let bytes = serde_json::to_vec(head).map_err(|_| SinkError::Queue)?;
        safe_file::write_in_dir(&self.dir, &self.name, &bytes).map_err(|_| SinkError::Queue)
    }
}

// An offset is only a speed-up within this process. Seek to the *start* of
// the acknowledged line so even the fast path rechecks its hash.
#[derive(Clone, Copy)]
struct Position {
    generation: i64,
    offset: u64,
}

#[derive(Default)]
struct Batch {
    lines: Vec<Line>,
    last: Option<Position>,
    gap: Option<(u64, u64)>,
}

enum ReadResult {
    Batch(Batch),
    Reset,
}

fn read_batch(
    log: &AuditFile,
    cursor: Option<&Head>,
    hint: Option<Position>,
    limit: usize,
) -> io::Result<ReadResult> {
    // Snapshot under the mutex, but do all I/O outside it. Generation zero
    // is the file active at startup, -1 its predecessor, etc. Unlike an inode
    // this identity can't be reused after a long outage.
    let (path, generation, active_size) = {
        let inner = log.inner.lock().map_err(|_| io::ErrorKind::Other)?;
        (inner.path.clone(), inner.generation, inner.size)
    };
    let mut files = Vec::new();
    for i in (0..=KEEP).rev() {
        let id = generation - i64::from(i);
        if hint.is_some_and(|p| id < p.generation) {
            continue;
        }
        let file = match regular(&path.with_file_name(log_name(i)), false) {
            Err(e) if i != 0 && e.kind() == io::ErrorKind::NotFound => continue,
            result => result,
        };
        files.push((id, file));
    }
    // If a rename raced the opens, retry on the writer's wake-up. Otherwise
    // the descriptors pin the same records even across subsequent rotations.
    if log
        .inner
        .lock()
        .map_err(|_| io::ErrorKind::Other)?
        .generation
        != generation
    {
        return Ok(ReadResult::Batch(Batch::default()));
    }
    let mut pending = cursor;
    let mut batch = Batch::default();
    let mut bytes = 0;
    let mut buf = Vec::new();
    for (id, file) in files {
        let mut file = file?;
        let mut offset = hint.filter(|p| p.generation == id).map_or(0, |p| p.offset);
        let end = if id == generation {
            active_size
        } else {
            file.metadata()?.len()
        };
        file.seek(SeekFrom::Start(offset))?;
        let mut reader = BufReader::new(file.take(end.saturating_sub(offset)));
        loop {
            let n = chain::next(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            let pos = Position {
                generation: id,
                offset,
            };
            offset += n as u64;
            let Entry::Chained(record) = chain::parse(&buf) else {
                continue;
            };
            if let Some(h) = pending {
                if record.seq < h.seq {
                    continue;
                }
                if record.seq == h.seq {
                    if digest(&buf) != h.hash {
                        return Ok(ReadResult::Reset);
                    }
                    pending = None;
                    continue;
                }
                // Cursor itself may just have rotated out.
                if record.seq > h.seq + 1 {
                    batch.gap = Some((h.seq + 1, record.seq - 1));
                } else if record.prev != h.hash {
                    return Ok(ReadResult::Reset);
                }
                pending = None;
            }
            bytes += buf.len();
            if bytes > MAX_LINE {
                return Ok(ReadResult::Batch(batch));
            }
            let raw = String::from_utf8(std::mem::take(&mut buf))
                .map_err(|_| io::ErrorKind::InvalidData)?;
            batch.lines.push(Line { raw, record });
            batch.last = Some(pos);
            if batch.lines.len() == limit {
                return Ok(ReadResult::Batch(batch));
            }
        }
    }
    if pending.is_some_and(|h| h.seq != 0) {
        return Ok(ReadResult::Reset);
    }
    Ok(ReadResult::Batch(batch))
}

struct Worker {
    sink: Box<dyn AuditSink>,
    log: Weak<AuditFile>,
    changed: watch::Receiver<u64>,
    checkpoint: Arc<Checkpoint>,
    cursor: Option<Head>,
    hint: Option<Position>,
    limit: usize,
}

impl Worker {
    fn new(log: &Arc<AuditFile>, sink: Box<dyn AuditSink>) -> Result<Self, String> {
        let path = log
            .inner
            .lock()
            .map_err(|_| "audit: lock poisoned")?
            .path
            .clone();
        let dir = safe_file::open_dir(path.parent().ok_or("audit: no state directory")?)?;
        let name = format!("audit-ship-{}.json", sink.kind());
        let checkpoint = Arc::new(Checkpoint { dir, name });
        let cursor = match safe_file::read_in_dir(&checkpoint.dir, &checkpoint.name, 1024)? {
            ReadFile::Missing => {
                // Save even before the first successful send: a restart during
                // the initial outage must not silently discard that backlog.
                checkpoint
                    .save(&log.initial)
                    .map_err(|_| "audit: cannot initialize cursor")?;
                Some(log.initial.clone())
            }
            ReadFile::Bytes(bytes) => serde_json::from_slice(&bytes).ok(),
            ReadFile::Skip(_) => return Err("audit: unsafe cursor file".into()),
        };
        if cursor.is_none() {
            log.write("sink_cursor_reset", json!({"sink":sink.kind()}))?;
        }
        Ok(Self {
            sink,
            log: Arc::downgrade(log),
            changed: log.changed.subscribe(),
            checkpoint,
            cursor,
            hint: None,
            limit: BATCH,
        })
    }

    fn event(&self, event: &str, mut fields: serde_json::Value) {
        fields["sink"] = self.sink.kind().into();
        if let Some(log) = self.log.upgrade()
            && log.write(event, fields).is_err()
        {
            eprintln!("audit: cannot record {event}");
        }
    }

    async fn step(&mut self) -> Result<Option<u64>, SinkError> {
        let log = self.log.upgrade().ok_or(SinkError::Queue)?;
        let (cursor, hint, limit) = (self.cursor.clone(), self.hint, self.limit);
        let result = spawn_blocking(move || read_batch(&log, cursor.as_ref(), hint, limit))
            .await
            .map_err(|_| SinkError::Queue)?
            .map_err(|_| SinkError::Queue)?;
        let batch = match result {
            ReadResult::Batch(batch) => batch,
            ReadResult::Reset => {
                self.cursor = None;
                self.hint = None;
                self.event("sink_cursor_reset", json!({}));
                return Ok(None);
            }
        };
        if let Some((from, to)) = batch.gap {
            // Keep the batch: writing the gap event itself can rotate away
            // the oldest retained file. Do not persist until send succeeds.
            self.cursor = Some(Head {
                seq: to,
                hash: batch.lines[0].record.prev.clone(),
            });
            self.hint = None;
            self.event("sink_gap", json!({"from":from,"to":to}));
        }
        let Some(last) = batch.lines.last() else {
            return Ok(None);
        };
        let head = Head {
            seq: last.record.seq,
            hash: digest(last.raw.as_bytes()),
        };
        self.sink.send(&batch.lines).await.inspect_err(|err| {
            if *err == SinkError::Status(413) {
                self.limit = (batch.lines.len() / 2).max(1);
            }
        })?;
        let checkpoint = Arc::clone(&self.checkpoint);
        // Hold the writer lock for the lifetime of the checkpoint write,
        // even if the owner is dropped while a send is in flight.
        let owner = self.log.upgrade().ok_or(SinkError::Queue)?;
        let head = spawn_blocking(move || {
            let _owner = owner;
            checkpoint.save(&head).map(|()| head)
        })
        .await
        .map_err(|_| SinkError::Queue)??;
        let behind = self.changed.borrow().saturating_sub(head.seq);
        self.hint = batch.last;
        self.cursor = Some(head);
        Ok(Some(behind))
    }

    async fn run(mut self) {
        let mut delay = 0;
        while self.log.strong_count() > 0 {
            self.changed.borrow_and_update();
            match self.step().await {
                Ok(Some(behind)) => {
                    if delay != 0 {
                        self.event("sink_up", json!({"behind":behind}));
                    }
                    delay = 0;
                }
                Ok(None) => {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(5), self.changed.changed()).await;
                }
                Err(error) => {
                    if delay == 0 {
                        self.event("sink_down", json!({"why":error.to_string()}));
                    }
                    delay = (delay * 2).clamp(1, 60);
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                }
            }
        }
    }
}
