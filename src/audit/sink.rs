//! Each sink has one consumer and a durable cursor, not a second log or an
//! unbounded channel. The writer publishes only a wake-up. Never hold its
//! mutex during a scan, checkpoint, or network operation.
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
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
    inode: u64,
    offset: u64,
}

#[derive(Default)]
struct Batch {
    lines: Vec<Line>,
    last: Option<Position>,
}

enum ReadResult {
    Batch(Batch),
    Reset,
    Gap(u64, u64),
}

fn snapshot(log: &AuditFile) -> io::Result<(Vec<File>, u64)> {
    // Pin the files across renames and bound the active one at the last
    // completed write. A slow consumer never holds these over a send.
    let inner = log.inner.lock().map_err(|_| io::ErrorKind::Other)?;
    let mut files = Vec::new();
    for i in (0..=KEEP).rev() {
        match regular(&inner.path.with_file_name(log_name(i)), false) {
            Err(e) if i != 0 && e.kind() == io::ErrorKind::NotFound => continue,
            result => files.push(result?),
        }
    }
    Ok((files, inner.size))
}

fn read_batch(
    log: &AuditFile,
    cursor: Option<&Head>,
    hint: Option<Position>,
    limit: usize,
) -> io::Result<ReadResult> {
    let (files, active_size) = snapshot(log)?;
    let mut start = 0;
    let mut offset = 0;
    if let Some(pos) = hint {
        for (i, file) in files.iter().enumerate() {
            if file.metadata()?.ino() == pos.inode {
                start = i;
                offset = pos.offset;
                break;
            }
        }
    }
    let mut pending = cursor;
    let mut batch = Batch::default();
    let mut bytes = 0;
    let mut buf = Vec::new();
    let active = files.len() - 1;
    for (i, mut file) in files.into_iter().enumerate().skip(start) {
        let meta = file.metadata()?;
        let end = if i == active { active_size } else { meta.len() };
        file.seek(SeekFrom::Start(offset))?;
        let mut reader = BufReader::new(file.take(end.saturating_sub(offset)));
        loop {
            let n = chain::next(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            let pos = Position {
                inode: meta.ino(),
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
                    return Ok(ReadResult::Gap(h.seq + 1, record.seq - 1));
                }
                if record.prev != h.hash {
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
        offset = 0;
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
            other => {
                self.cursor = None;
                self.hint = None;
                match other {
                    ReadResult::Gap(from, to) => {
                        self.event("sink_gap", json!({"from":from,"to":to}))
                    }
                    _ => self.event("sink_cursor_reset", json!({})),
                }
                return Ok(None);
            }
        };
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
