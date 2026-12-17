use super::*;
use crate::audit::AUDIT_FILE;
use crate::testutil::temp_dir;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
struct Fake {
    received: Mutex<Vec<String>>,
    fail: AtomicBool,
    hang: AtomicBool,
    reject_large: AtomicBool,
    attempted: tokio::sync::Notify,
}

#[async_trait]
impl AuditSink for Arc<Fake> {
    fn kind(&self) -> &'static str {
        "fake"
    }
    async fn send(&self, lines: &[Line]) -> Result<(), SinkError> {
        if self.hang.load(Ordering::SeqCst) {
            self.attempted.notify_one();
            return std::future::pending().await;
        }
        if self.fail.load(Ordering::SeqCst) {
            self.attempted.notify_one();
            return Err(SinkError::Status(503));
        }
        if self.reject_large.load(Ordering::SeqCst) && lines.len() > 1 {
            return Err(SinkError::Status(413));
        }
        assert!(lines.len() <= BATCH);
        assert!(lines.iter().map(|l| l.raw.len()).sum::<usize>() <= MAX_LINE);
        self.received
            .lock()
            .expect("lock")
            .extend(lines.iter().map(|l| l.raw.clone()));
        self.attempted.notify_one();
        Ok(())
    }
}

fn worker(log: &Arc<AuditFile>, fake: &Arc<Fake>) -> Worker {
    Worker::new(log, Box::new(fake.clone())).expect("worker")
}

#[tokio::test]
async fn first_enable_then_restart_in_an_outage_and_resume() {
    let dir = temp_dir("resume");
    let fake = Arc::new(Fake::default());
    let old = AuditFile::open(&dir).expect("old");
    old.write("old", json!({})).expect("write");
    drop(old);
    for i in 0..3 {
        let log = Arc::new(AuditFile::open(&dir).expect("open"));
        let mut w = worker(&log, &fake);
        for _ in 0..101 {
            log.write("start", json!({"i":i})).expect("write");
        }
        fake.fail.store(i == 0, Ordering::SeqCst);
        if i == 0 {
            assert!(w.step().await.is_err());
        } else {
            while w.step().await.expect("send").is_some() {}
        }
    }
    let raw = fs::read_to_string(dir.join(AUDIT_FILE)).expect("audit");
    let received = fake.received.lock().expect("lock");
    assert_eq!(received.as_slice(), raw.lines().skip(2).collect::<Vec<_>>());
    let mut check = chain::Check::default();
    check
        .read("export", received.join("\n").as_bytes())
        .expect("links");
    assert!(check.finish().expect("verify").contains("seq 3..305"));
    assert_eq!(
        fs::metadata(dir.join("audit-ship-fake.json"))
            .expect("cursor")
            .mode()
            & 0o777,
        0o600
    );
}

#[tokio::test]
async fn split_oversized_batches_without_advancing_on_rejection() {
    let dir = temp_dir("split");
    let log = Arc::new(AuditFile::open(&dir).expect("open"));
    let fake = Arc::new(Fake::default());
    fake.reject_large.store(true, Ordering::SeqCst);
    let mut w = worker(&log, &fake);
    log.write("start", json!({})).expect("write");
    assert_eq!(w.step().await, Err(SinkError::Status(413)));
    assert_eq!(w.step().await, Ok(Some(1)));
    assert_eq!(w.step().await, Ok(Some(0)));
    let text = fs::read_to_string(dir.join(AUDIT_FILE)).expect("read");
    assert_eq!(
        fake.received.lock().expect("lock").join("\n"),
        text.trim_end()
    );
}

#[tokio::test]
async fn rotation_gap_and_restore_reset_are_reported() {
    let dir = temp_dir("gap");
    let log = Arc::new(AuditFile::open_with_limit(&dir, 200).expect("open"));
    let fake = Arc::new(Fake::default());
    let mut w = worker(&log, &fake);
    w.step().await.expect("initial");
    for _ in 0..30 {
        log.write("request", json!({})).expect("write");
    }
    w.step().await.expect("gap");
    let text = fs::read_to_string(dir.join(AUDIT_FILE)).expect("read");
    assert!(text.contains("sink_gap") && text.contains("\"from\":2") && text.contains("\"to\":20"));
    assert!(fake.received.lock().expect("lock")[1].contains("\"seq\":21"));
    w.step().await.expect("resume");
    let mut bad = w.cursor.clone().expect("cursor");
    bad.hash = digest(b"restored");
    w.checkpoint.save(&bad).expect("save");
    let mut w = worker(&log, &fake);
    w.step().await.expect("reset");
    assert!(
        fs::read_to_string(dir.join(AUDIT_FILE))
            .expect("read")
            .contains("sink_cursor_reset")
    );
    assert!(w.step().await.expect("resend").is_some());
}

#[tokio::test]
async fn outage_is_reported_once_and_a_stuck_sender_cannot_gate_writes() {
    let dir = temp_dir("outage");
    let log = Arc::new(AuditFile::open(&dir).expect("open"));
    let fake = Arc::new(Fake::default());
    fake.fail.store(true, Ordering::SeqCst);
    let task = tokio::spawn(worker(&log, &fake).run());
    tokio::time::timeout(Duration::from_secs(10), async {
        for _ in 0..2 {
            fake.attempted.notified().await;
        }
        fake.fail.store(false, Ordering::SeqCst);
        loop {
            fake.attempted.notified().await;
            if fake
                .received
                .lock()
                .expect("lock")
                .iter()
                .any(|l| l.contains("sink_up"))
            {
                break;
            }
        }
        fake.hang.store(true, Ordering::SeqCst);
        log.write("stuck", json!({})).expect("write");
        fake.attempted.notified().await;
        let log = log.clone();
        spawn_blocking(move || log.write("release", json!({})))
            .await
            .expect("join")
            .expect("write");
    })
    .await
    .expect("no blocking");
    task.abort();
    let text = fs::read_to_string(dir.join(AUDIT_FILE)).expect("read");
    assert_eq!(text.matches("sink_down").count(), 1);
    assert_eq!(text.matches("sink_up").count(), 1);
    assert!(text.contains("status 503"));
}
