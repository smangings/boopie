//! Read-only views of the writer's committed prefix. Only the shipping worker
//! tracks a cursor or checks links; the activity page is not a verifier.
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use super::{AuditFile, KEEP, MAX_BYTES, MAX_LINE, log_name, regular};

pub(super) struct Snapshot {
    pub generation: i64,
    pub active_size: u64,
    pub files: Vec<(i64, io::Result<File>)>,
    incomplete: bool,
}

pub(crate) struct History<T> {
    pub rows: Vec<T>,
    pub more: bool,
    pub incomplete: bool,
}

impl AuditFile {
    // Generation zero is the file active at startup, -1 its predecessor, etc.
    // Do no I/O under the writer lock. If rotation raced the opens, discard
    // them all. After the check, the descriptors pin the files across renames.
    pub(super) fn snapshot(&self, oldest: Option<i64>) -> io::Result<Option<Snapshot>> {
        let (path, generation, active_size, mut incomplete) = {
            let inner = self.inner.lock().map_err(|_| io::ErrorKind::Other)?;
            (
                inner.path.clone(),
                inner.generation,
                inner.size,
                inner.failed != 0,
            )
        };
        let mut files = Vec::new();
        for i in (0..=KEEP).rev() {
            let id = generation - i64::from(i);
            if oldest.is_some_and(|min| id < min) {
                continue;
            }
            let file = match regular(&path.with_file_name(log_name(i)), false) {
                Err(e) if i != 0 && e.kind() == io::ErrorKind::NotFound => {
                    incomplete |= !files.is_empty();
                    continue;
                }
                result => result,
            };
            files.push((id, file));
        }
        #[cfg(test)]
        if self
            .append_during_snapshot
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            self.write("event", serde_json::json!({}))
                .expect("concurrent append");
        }
        if self
            .inner
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .generation
            != generation
        {
            return Ok(None);
        }
        Ok(Some(Snapshot {
            generation,
            active_size,
            files,
            incomplete,
        }))
    }

    /// Filter before limiting. Keep the permit in the blocking task even if
    /// the browser disconnects. Don't queue scans behind a busy reader pool.
    pub(crate) async fn recent<T: Send + 'static>(
        self: &Arc<Self>,
        limit: usize,
        select: impl Fn(&[u8]) -> Result<Option<T>, ()> + Send + 'static,
    ) -> Result<History<T>, ()> {
        let permit = self.readers.clone().try_acquire_owned().map_err(|_| ())?;
        let log = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            for _ in 0..3 {
                if let Some(snapshot) = log.snapshot(None).map_err(|_| ())? {
                    return snapshot.scan(limit, select).map_err(|_| ());
                }
            }
            Err(())
        })
        .await
        .map_err(|_| ())?
    }
}

impl Snapshot {
    fn scan<T>(
        self,
        limit: usize,
        select: impl Fn(&[u8]) -> Result<Option<T>, ()>,
    ) -> io::Result<History<T>> {
        let mut result = History {
            rows: Vec::new(),
            more: false,
            incomplete: self.incomplete,
        };
        // One rotation at a time, at most KEEP + 1 files. Even a substituted
        // sparse file can't expand the read or allocation beyond MAX_BYTES.
        let mut buf = Vec::new();
        for (id, file) in self.files.into_iter().rev() {
            let file = file?;
            let end = if id == self.generation {
                self.active_size
            } else {
                file.metadata()?.len()
            };
            let start = end.saturating_sub(MAX_BYTES);
            buf.resize((end - start) as usize, 0);
            file.read_exact_at(&mut buf, start)?;
            let mut lines = buf.split_inclusive(|b| *b == b'\n');
            if start != 0 {
                result.incomplete = true;
                lines.next(); // May start in the middle of a record.
            }
            for line in lines.rev() {
                let Some(raw) = line.strip_suffix(b"\n").filter(|s| s.len() <= MAX_LINE) else {
                    result.incomplete = true;
                    continue;
                };
                match select(raw) {
                    Err(()) => result.incomplete = true,
                    Ok(None) => (),
                    Ok(Some(row)) => {
                        if result.rows.len() == limit {
                            result.more = true;
                            return Ok(result);
                        }
                        result.rows.push(row);
                    }
                }
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::temp_dir;
    use serde_json::{Value, json};
    use std::fs;

    fn sequence(raw: &[u8]) -> Result<Option<u64>, ()> {
        let record: Value = serde_json::from_slice(raw).map_err(|_| ())?;
        Ok(record["seq"].as_u64())
    }

    #[tokio::test]
    async fn snapshot_pins_rotations_and_excludes_later_appends() {
        let dir = temp_dir("history");
        let log = Arc::new(AuditFile::open_with_limit(&dir, 1).expect("open"));
        // Opening a fresh log writes chain_start at sequence one.
        for _ in 0..2 {
            log.write("event", json!({})).expect("append");
        }
        let pinned = log.snapshot(None).expect("snapshot").expect("stable");
        log.write("event", json!({})).expect("rotate");
        assert_eq!(pinned.scan(3, sequence).expect("scan").rows, [3, 2, 1]);
        let history = log.recent(4, sequence).await.expect("read");
        assert_eq!(history.rows, [4, 3, 2, 1]);
        assert!(!history.more && !history.incomplete);
        let permits = log.readers.try_acquire_many(2).expect("idle");
        assert!(log.recent(1, sequence).await.is_err());
        drop(permits);
        let limited = log.recent(1, sequence).await.expect("read");
        assert!(limited.more);
        assert_eq!(limited.rows, [4]);
    }

    #[tokio::test]
    async fn rotation_during_open_retries_and_a_missing_middle_file_flags_a_gap() {
        let dir = temp_dir("history-retry");
        let log = Arc::new(AuditFile::open_with_limit(&dir, 1).expect("open"));
        // Every append rotates. Force the fourth record between opening the
        // descriptors and checking their generation, without a timing race.
        for _ in 0..2 {
            log.write("event", json!({})).expect("append");
        }
        log.append_during_snapshot
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let fresh = log.recent(4, sequence).await.expect("retry");
        assert_eq!(fresh.rows, [4, 3, 2, 1]);
        assert!(!fresh.more && !fresh.incomplete);

        fs::remove_file(dir.join(log_name(2))).expect("remove middle rotation");
        let gapped = log.recent(4, sequence).await.expect("read across gap");
        assert_eq!(gapped.rows, [4, 3, 1]);
        assert!(gapped.incomplete);
    }

    #[tokio::test]
    async fn oversized_rotation_reads_only_its_bounded_suffix() {
        let dir = temp_dir("history-sparse");
        let log = Arc::new(AuditFile::open(&dir).expect("open"));
        let file = File::create(dir.join(log_name(1))).expect("older");
        file.write_all_at(b"{\"seq\":99}\n", 0).expect("prefix");
        file.write_all_at(b"\n{\"seq\":100}\n", MAX_BYTES * 2)
            .expect("suffix");
        let history = log.recent(10, sequence).await.expect("read");
        assert_eq!(history.rows, [1, 100]);
        assert!(history.incomplete);
    }

    #[tokio::test]
    async fn only_complete_committed_bounded_lines_reach_the_filter() {
        let dir = temp_dir("history-bounds");
        let log = Arc::new(AuditFile::open(&dir).expect("open"));
        let pinned = log.snapshot(None).expect("snapshot").expect("stable");
        log.write("event", json!({})).expect("append");
        assert_eq!(pinned.scan(10, sequence).expect("scan").rows, [1]);
        log.fail_next_append(8);
        assert!(log.write("event", json!({})).is_err());
        let mut bytes = vec![b' '; MAX_LINE + 1];
        bytes.extend_from_slice(b"{\"seq\":99}\n{\"seq\":100}");
        fs::write(dir.join(log_name(1)), bytes).expect("older");
        let history = log
            .recent(10, |raw| {
                assert!(raw.len() <= MAX_LINE);
                sequence(raw)
            })
            .await
            .expect("scan");
        assert_eq!(history.rows, [2, 1]);
        assert!(history.incomplete);
        assert_eq!(log.health(), "audit writable: no\n");
        fs::hard_link(dir.join(log_name(1)), dir.join("other")).expect("link");
        assert!(log.recent(10, sequence).await.is_err());
    }
}
