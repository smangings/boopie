use super::*;
use crate::audit::{AUDIT_FILE, chain};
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
async fn breaks_are_a_barrier_before_delivery_and_checkpoint() {
    for kind in ["corrupt", "delete", "edit", "insert", "oversized"] {
        let dir = temp_dir("broken");
        let path = dir.join(AUDIT_FILE);
        let log = Arc::new(AuditFile::open(&dir).expect("open"));
        let fake = Arc::new(Fake::default());
        let mut w = worker(&log, &fake);
        w.step().await.expect("anchor");
        for n in 2..=5 {
            log.write("request", json!({"n":n})).expect("write");
        }
        let raw = fs::read_to_string(&path).expect("read");
        let mut lines: Vec<String> = raw.lines().map(str::to_owned).collect();
        match kind {
            "delete" => {
                lines.remove(2);
            }
            "edit" => lines[2] = lines[2].replace("request", "altered"),
            "insert" => lines.insert(2, "{\"".into()),
            "oversized" => lines[2] = "x".repeat(MAX_LINE + 8),
            _ => lines[2] = "bad-marker".into(),
        }
        drop(w);
        drop(log);
        fs::write(&path, format!("{}\n", lines.join("\n"))).expect("tamper");
        let log = Arc::new(AuditFile::open(&dir).expect("reopen"));
        let mut w = worker(&log, &fake);
        let checkpoint = || {
            serde_json::from_slice::<Head>(
                &fs::read(dir.join("audit-ship-fake.json")).expect("read"),
            )
            .expect("cursor")
            .seq
        };
        let after = if kind == "edit" { 3 } else { 2 };
        w.step().await.expect("accepted prefix");
        assert_eq!(checkpoint(), after);
        assert!(
            !fs::read_to_string(&path)
                .expect("read")
                .contains("sink_break")
        );
        // If even the local evidence cannot be written, neither the sink
        // nor its durable cursor may get past the accepted prefix.
        log.fail_next_append(0);
        assert_eq!(w.step().await, Err(SinkError::Queue));
        assert_eq!(checkpoint(), after);
        assert_eq!(fake.received.lock().expect("lock").len() as u64, after);
        fake.fail.store(true, Ordering::SeqCst);
        assert_eq!(w.step().await, Err(SinkError::Status(503)));
        let local = fs::read_to_string(&path).expect("read");
        assert!(local.contains("sink_break") && local.contains(&format!("\"after\":{after}")));
        assert!(!local.contains("sink_gap"));
        assert_eq!(checkpoint(), after);
        fake.fail.store(false, Ordering::SeqCst);
        for _ in 0..5 {
            if w.step().await.expect("continue").is_none() {
                break;
            }
        }
        let received = fake.received.lock().expect("lock").join("\n");
        assert!(received.contains("\"n\":4") && received.contains("\"n\":5"));
        assert_eq!(received.matches("sink_break").count(), 1);
        assert!(!received.contains("bad-marker"));
        if kind == "corrupt" {
            assert!(received.contains(&digest(b"bad-marker")));
        }
        if kind == "edit" {
            assert!(received.contains("altered"));
        }
        assert_eq!(checkpoint(), 7); // recovery marker and sink_break
    }
}

#[tokio::test]
async fn lost_hint_is_not_a_lost_cursor_and_recovered_fragments_stay_local() {
    let dir = temp_dir("torn-ship");
    let path = dir.join(AUDIT_FILE);
    let log = Arc::new(AuditFile::open(&dir).expect("open"));
    let fake = Arc::new(Fake::default());
    let mut w = worker(&log, &fake);
    w.step().await.expect("anchor");
    w.hint.as_mut().expect("hint").offset += 1;
    log.write("request", json!({})).expect("write");
    w.step().await.expect("retry scan");
    drop(log);
    let mut bytes = fs::read(&path).expect("read");
    bytes.extend_from_slice(b"bad-marker\xff");
    fs::write(&path, bytes).expect("crash");
    let log = Arc::new(AuditFile::open(&dir).expect("recover"));
    log.write("start", json!({})).expect("start");
    let mut w = worker(&log, &fake);
    assert!(w.step().await.expect("send").is_some());
    let received = fake.received.lock().expect("lock").join("\n");
    assert!(!received.contains("bad-marker") && !received.contains("sink_"));
    assert!(received.contains("torn_tail"));
    let mut check = chain::Check::default();
    check.read("export", received.as_bytes()).expect("links");
    assert!(check.finish().expect("summary").contains("torn 1"));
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
    let reset = fs::read_to_string(dir.join(AUDIT_FILE)).expect("read");
    assert!(reset.contains("sink_cursor_reset") && reset.contains("hash mismatch"));
    assert!(reset.contains(&format!("\"cursor_seq\":{}", bad.seq)));
    assert!(
        !fake
            .received
            .lock()
            .expect("lock")
            .iter()
            .any(|line| line.contains("sink_break"))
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
