use std::path::PathBuf;

use ap_client::CredentialQuery;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::time::advance;

use super::*;
use crate::push::Recorder;

mod scheduling;
use crate::testutil::temp_dir;

pub const ITEM: &str = "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37";
pub const EMAIL: &str = "approver@example.com";
pub const ORIGIN: &str = "https://aac.example.com";

pub struct Fixture {
    pub broker: Arc<Broker>,
    pub push: Arc<Recorder>,
    pub dir: PathBuf,
    pub secret: String,
}

pub fn fixture() -> Fixture {
    fixture_with(temp_dir("broker"), Settings::new(ORIGIN))
}

pub fn fixture_with(dir: PathBuf, settings: Settings) -> Fixture {
    // Generated per test; never a real token.
    let secret = format!("0.{}", random_hex(16));
    let push = Arc::new(Recorder::default());
    let broker = Broker::new(
        settings,
        Item::for_tests(ITEM, "example item (test)", &secret),
        vec!["mac".into(), "alpha".into()],
        &IdentityFingerprint([9; 32]),
        &dir,
        Arc::clone(&push) as Arc<dyn Notifier>,
    )
    .expect("broker starts");
    Fixture {
        broker,
        push,
        dir,
        secret,
    }
}

pub fn fp(n: u8) -> IdentityFingerprint {
    IdentityFingerprint([n; 32])
}

pub type ReplyRx = oneshot::Receiver<CredentialRequestReply>;

/// One request, in the order the SDK's event loop produces it: handshake,
/// audit hook, then the request on the channel.
pub fn ask_query(
    b: &Arc<Broker>,
    fp: IdentityFingerprint,
    name: &str,
    q: CredentialQuery,
    request_id: &str,
) -> ReplyRx {
    b.on_handshake(&fp, Some(name));
    b.on_requested(&fp, &q, request_id);
    let (tx, rx) = oneshot::channel();
    b.on_request(q, fp, tx);
    rx
}

pub fn ask(b: &Arc<Broker>, fp: IdentityFingerprint, name: &str, id: &str) -> ReplyRx {
    ask_query(
        b,
        fp,
        name,
        CredentialQuery::Id(id.to_owned()),
        &format!("req-{}", random_hex(4)),
    )
}

pub fn reason_id(reason: &str) -> String {
    format!("{ITEM}::{reason}")
}

pub fn waiting(b: &Broker) -> Vec<String> {
    b.overview()
        .requests
        .into_iter()
        .filter(|r| r.status == Status::Waiting)
        .map(|r| r.id)
        .collect()
}

/// `Some(true)` released, `Some(false)` denied (or sender dropped), `None` still waiting.
pub fn outcome(rx: &mut ReplyRx) -> Option<bool> {
    match rx.try_recv() {
        Ok(r) => Some(r.approved && r.credential.is_some()),
        Err(TryRecvError::Closed) => Some(false),
        Err(TryRecvError::Empty) => None,
    }
}

pub async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

fn audit_lines(dir: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.join(crate::audit::AUDIT_FILE))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
        .collect()
}

fn events(dir: &std::path::Path) -> Vec<String> {
    audit_lines(dir)
        .iter()
        .filter_map(|l| l["event"].as_str().map(str::to_owned))
        .collect()
}

fn has_hex_run(s: &str, n: usize) -> bool {
    let mut run = 0;
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run >= n {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

#[tokio::test(start_paused = true)]
async fn metrics_count_final_decisions_without_identity_or_request_data() {
    let f = fixture();
    let b = &f.broker;
    let before = crate::metrics::tests::series(&b.render_metrics(0), &[]);
    b.set_relay_up(true);
    b.set_relay_up(true);
    assert!(b.render_metrics(0).contains("aac_broker_relay_up 1\n"));
    b.set_relay_up(false);
    let request = || ask(b, fp(5), "private-psk", &reason_id("private reason"));
    let mut first = request();
    assert!(
        b.render_metrics(0)
            .contains("aac_broker_requests_waiting 1\n")
    );
    let id = &waiting(b)[0];
    assert_eq!(b.deny(id, EMAIL), Decision::Done);
    assert_eq!(b.deny(id, EMAIL), Decision::AlreadyDecided);
    assert_eq!(outcome(&mut first), Some(false));
    let mut late = request();
    advance(Duration::from_secs(101)).await;
    settle().await;
    assert_eq!(outcome(&mut late), Some(false));
    let mut allowed = request();
    assert_eq!(b.approve(&waiting(b)[0], EMAIL, Some(1)), Decision::Done);
    assert_eq!(outcome(&mut allowed), Some(true));
    assert_eq!(outcome(&mut request()), Some(true));
    for _ in 0..2 {
        assert_eq!(
            outcome(&mut ask(b, fp(5), "private-psk", ITEM)),
            Some(false)
        );
    }
    b.on_sent(
        true,
        &fp(5),
        "private-id",
        &CredentialQuery::Id(ITEM.to_owned()),
        Some("private-item-id"),
    );
    let text = b.render_metrics(0);
    assert_eq!(before, crate::metrics::tests::series(&text, &[]));
    for value in [
        "private-psk",
        "private reason",
        "private-id",
        ITEM,
        "example item",
        EMAIL,
        id,
        &f.secret,
        &fp_hex(&fp(5)),
        &fp_grouped(&fp(5)),
    ] {
        assert!(!text.contains(value));
    }
    for sample in [
        "relay_up 0",
        "relay_transitions_total{state=\"up\"} 1",
        "relay_transitions_total{state=\"down\"} 1",
        "requests_waiting 0",
        "windows_open 1",
        "approval_wait_seconds_count 3",
        "refusals_total{reason=\"no_reason\"} 2",
        "releases_total{outcome=\"sent\"} 1",
    ] {
        assert!(text.contains(&format!("aac_broker_{sample}\n")), "{sample}");
    }
    for outcome in ["approved", "denied", "expired", "auto_released"] {
        assert!(
            text.contains(&format!(
                "aac_broker_requests_total{{outcome=\"{outcome}\"}} 1\n"
            )),
            "{outcome}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn expiry_race_tap_at_100s_plus_minus_1() {
    for (secs, released) in [(99, true), (100, false), (101, false)] {
        let f = fixture();
        let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("race"));
        let id = waiting(&f.broker).pop().expect("waiting");
        advance(Duration::from_secs(secs)).await;
        settle().await;
        let d = f.broker.approve(&id, EMAIL, None);
        if released {
            assert_eq!(d, Decision::Done, "tap at {secs} s");
            let reply = rx.try_recv().expect("reply sent");
            assert!(reply.approved);
            let cred = reply.credential.expect("credential");
            assert_eq!(
                cred.password.as_deref().map(|s| s.as_str()),
                Some(f.secret.as_str())
            );
        } else {
            assert_eq!(d, Decision::Expired, "tap at {secs} s");
            assert_eq!(
                outcome(&mut rx),
                Some(false),
                "nothing released at {secs} s"
            );
            let view = f.broker.request_view(&id).expect("still listed");
            assert_eq!(view.status, Status::Expired);
            // A second tap is still a no-op.
            assert_eq!(f.broker.approve(&id, EMAIL, Some(5)), Decision::Expired);
            assert_eq!(f.broker.deny(&id, EMAIL), Decision::Expired);
            assert!(f.broker.overview().windows.is_empty());
        }
        let ev = events(&f.dir);
        assert_eq!(
            ev.iter().filter(|e| *e == "expire").count(),
            usize::from(!released)
        );
        assert_eq!(
            ev.iter().filter(|e| *e == "approve").count(),
            usize::from(released)
        );
    }
}

/// The tap reaches `approve` before the expiry task has run, so only the
/// re-check on submit stands between it and a release. Time passes between
/// the hook (receipt) and the consumer, as when the SDK's channel is backed up.
#[tokio::test(start_paused = true)]
async fn expiry_rechecked_on_submit_before_the_timer_runs() {
    for (secs, released) in [(99, true), (100, false), (101, false)] {
        let f = fixture();
        let q = CredentialQuery::Id(reason_id("race"));
        f.broker.on_handshake(&fp(1), Some("mac"));
        f.broker
            .on_requested(&fp(1), &q, &format!("req-race-{secs}"));
        advance(Duration::from_secs(secs)).await;
        let (tx, mut rx) = oneshot::channel();
        f.broker.on_request(q, fp(1), tx);
        // No yield: the expiry task spawned above has not run yet.
        let id = waiting(&f.broker).pop().expect("waiting");
        let d = f.broker.approve(&id, EMAIL, None);
        if released {
            assert_eq!(d, Decision::Done, "tap at {secs} s");
            assert_eq!(outcome(&mut rx), Some(true));
        } else {
            assert_eq!(d, Decision::Expired, "tap at {secs} s");
            assert_eq!(outcome(&mut rx), Some(false));
            let lines = audit_lines(&f.dir);
            let via: Vec<&str> = lines
                .iter()
                .filter(|l| l["event"] == "expire")
                .filter_map(|l| l["via"].as_str())
                .collect();
            assert_eq!(
                via,
                vec!["late tap"],
                "expired by the submit check at {secs} s"
            );
        }
        // Whatever the timer does later changes nothing.
        settle().await;
        advance(Duration::from_secs(200)).await;
        settle().await;
        assert_eq!(
            events(&f.dir).iter().filter(|e| *e == "expire").count(),
            usize::from(!released)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn reminder_at_45s_and_expiry_push_at_100s() {
    let f = fixture();
    let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("deploy beta"));
    let pushes = f.push.take();
    let ask_push = pushes
        .iter()
        .find(|p| p.title == "Approve mac?")
        .expect("request push");
    assert_eq!(ask_push.priority, Priority::High);
    assert!(ask_push.body.contains("example item (test)"));
    assert!(ask_push.body.contains("deploy beta"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(
        ask_push.click.as_deref(),
        Some(format!("{ORIGIN}/r/{id}").as_str())
    );

    advance(Duration::from_secs(44)).await;
    settle().await;
    assert!(f.push.take().is_empty());
    advance(Duration::from_secs(1)).await;
    settle().await;
    let p = f.push.take();
    assert_eq!(p.len(), 1);
    assert!(p[0].title.starts_with("Still waiting"));
    assert_eq!(p[0].priority, Priority::High);

    advance(Duration::from_secs(54)).await;
    settle().await;
    assert!(f.push.take().is_empty());
    assert_eq!(outcome(&mut rx), None);
    advance(Duration::from_secs(1)).await;
    settle().await;
    let p = f.push.take();
    assert_eq!(p.len(), 1);
    assert!(p[0].title.starts_with("Expired"));
    assert_eq!(outcome(&mut rx), Some(false));
    assert!(events(&f.dir).contains(&"expire".to_string()));
}

#[tokio::test]
async fn unknown_item_and_missing_reason_are_denied_at_once() {
    let f = fixture();
    let queries = [
        CredentialQuery::Id("no-such-item::test".into()),
        CredentialQuery::Id(ITEM.into()),
        CredentialQuery::Id(format!("{ITEM}::")),
        CredentialQuery::Id(format!("{ITEM}::   ")),
        CredentialQuery::Id(format!("{ITEM}::\n\t")),
        CredentialQuery::Id(format!("{}::why", ITEM.to_uppercase())),
        CredentialQuery::Domain("example.com".into()),
        CredentialQuery::Search("bws".into()),
    ];
    for (n, q) in queries.into_iter().enumerate() {
        // One fingerprint per case: repeats from one fingerprint are throttled.
        let who = fp(10 + u8::try_from(n).expect("few cases"));
        let mut rx = ask_query(&f.broker, who, "mac", q, &format!("req-deny-{n}"));
        assert_eq!(outcome(&mut rx), Some(false), "case {n}");
        assert!(
            waiting(&f.broker).is_empty(),
            "case {n} left a request waiting"
        );
        let pushes = f.push.take();
        let denial = pushes
            .iter()
            .find(|p| p.title.starts_with("Denied"))
            .expect("denial pushed");
        assert_eq!(denial.priority, Priority::High);
    }
    let lines = audit_lines(&f.dir);
    let whys: Vec<&str> = lines
        .iter()
        .filter(|l| l["event"] == "deny")
        .filter_map(|l| l["why"].as_str())
        .collect();
    assert_eq!(whys.iter().filter(|w| **w == "unknown item").count(), 2);
    assert_eq!(whys.iter().filter(|w| **w == "no reason given").count(), 4);
    assert_eq!(
        whys.iter()
            .filter(|w| **w == "only --id requests are served")
            .count(),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn window_releases_per_requester_and_ends() {
    let f = fixture();
    let mut first = ask(&f.broker, fp(1), "mac", &reason_id("one"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.approve(&id, EMAIL, Some(1)), Decision::Done);
    assert_eq!(outcome(&mut first), Some(true));
    assert_eq!(f.broker.overview().windows.len(), 1);
    f.push.take();

    // Inside the window: released at once, pushed at default priority, audited.
    let mut second = ask(&f.broker, fp(1), "mac", &reason_id("two"));
    assert_eq!(outcome(&mut second), Some(true));
    let p = f.push.take();
    let release = p
        .iter()
        .find(|p| p.title == "Released to mac")
        .expect("auto-release pushed");
    assert_eq!(release.priority, Priority::Default);
    assert!(events(&f.dir).contains(&"auto_release".to_string()));

    // Same item, another requester: asks.
    let mut other = ask(&f.broker, fp(2), "alpha", &reason_id("three"));
    assert_eq!(outcome(&mut other), None);

    // After the window: asks again.
    advance(Duration::from_secs(61)).await;
    settle().await;
    f.broker.housekeeping();
    assert!(f.broker.overview().windows.is_empty());
    assert!(events(&f.dir).contains(&"window_end".to_string()));
    let mut third = ask(&f.broker, fp(1), "mac", &reason_id("four"));
    assert_eq!(outcome(&mut third), None);
}

#[tokio::test]
async fn revoked_window_asks_again() {
    let f = fixture();
    let mut first = ask(&f.broker, fp(1), "mac", &reason_id("one"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.approve(&id, EMAIL, Some(30)), Decision::Done);
    assert_eq!(outcome(&mut first), Some(true));
    assert!(f.broker.revoke_window(&fp(1), ITEM, EMAIL));
    assert!(!f.broker.revoke_window(&fp(1), ITEM, EMAIL));
    let mut next = ask(&f.broker, fp(1), "mac", &reason_id("two"));
    assert_eq!(outcome(&mut next), None);
    assert!(events(&f.dir).contains(&"window_revoke".to_string()));
    assert!(
        f.push
            .take()
            .iter()
            .any(|p| p.title.starts_with("Window closed"))
    );
}

#[tokio::test]
async fn window_minutes_are_bounded() {
    let f = fixture();
    let _rx = ask(&f.broker, fp(1), "mac", &reason_id("one"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.approve(&id, EMAIL, Some(0)), Decision::Failed);
    assert_eq!(f.broker.approve(&id, EMAIL, Some(121)), Decision::Failed);
    assert_eq!(waiting(&f.broker).len(), 1);
}

#[test]
fn a_second_broker_cannot_use_the_same_state_directory() {
    let dir = temp_dir("state-lock");
    let f = fixture_with(dir.clone(), Settings::new(ORIGIN));
    match Broker::new(
        Settings::new(ORIGIN),
        Item::for_tests(ITEM, "example item (test)", "0.second"),
        vec!["mac".into()],
        &IdentityFingerprint([9; 32]),
        &dir,
        Arc::new(Recorder::default()) as Arc<dyn Notifier>,
    ) {
        Err(err) => assert!(err.contains("in use"), "{err}"),
        Ok(_) => panic!("second broker started"),
    }
    drop(f);
    fixture_with(dir, Settings::new(ORIGIN));
}

#[tokio::test]
async fn replayed_request_id_is_denied_even_after_restart() {
    let dir = temp_dir("replay-broker");
    let f = fixture_with(dir.clone(), Settings::new(ORIGIN));
    let q = CredentialQuery::Id(reason_id("first"));
    let mut rx = ask_query(&f.broker, fp(1), "mac", q.clone(), "req-123-abcd");
    assert_eq!(outcome(&mut rx), None);
    let mut again = ask_query(&f.broker, fp(1), "mac", q.clone(), "req-123-abcd");
    assert_eq!(outcome(&mut again), Some(false));
    drop(f);

    let f = fixture_with(dir, Settings::new(ORIGIN));
    let mut after = ask_query(&f.broker, fp(1), "mac", q, "req-123-abcd");
    assert_eq!(outcome(&mut after), Some(false));
    let lines = audit_lines(&f.dir);
    assert!(
        lines
            .iter()
            .any(|l| l["why"] == "request ID seen in the last 24 h")
    );
}

#[tokio::test]
async fn deny_listed_fingerprint_is_refused_and_persists() {
    let dir = temp_dir("deny-broker");
    let f = fixture_with(dir.clone(), Settings::new(ORIGIN));
    let mut pending = ask(&f.broker, fp(1), "mac", &reason_id("one"));
    let mut done = ask(&f.broker, fp(1), "mac", &reason_id("two"));
    let id = waiting(&f.broker).into_iter().next().expect("waiting");
    // Open a window from one of them, then deny-list the requester.
    assert_eq!(f.broker.approve(&id, EMAIL, Some(30)), Decision::Done);
    assert_eq!(f.broker.deny_list_add(&fp(1), EMAIL), Ok(true));
    // Its window closed and its other waiting request was denied.
    assert!(f.broker.overview().windows.is_empty());
    let results = [outcome(&mut pending), outcome(&mut done)];
    assert!(results.contains(&Some(true)) && results.contains(&Some(false)));
    assert!(waiting(&f.broker).is_empty());

    let mut refused = ask(&f.broker, fp(1), "mac", &reason_id("three"));
    assert_eq!(outcome(&mut refused), Some(false));
    // Other requesters are unaffected.
    let mut other = ask(&f.broker, fp(2), "alpha", &reason_id("four"));
    assert_eq!(outcome(&mut other), None);
    drop(f);

    let f = fixture_with(dir, Settings::new(ORIGIN));
    let mut still = ask(&f.broker, fp(1), "mac", &reason_id("five"));
    assert_eq!(outcome(&mut still), Some(false));
    assert!(f.broker.overview().pairings.iter().any(|p| p.deny_listed));
    assert_eq!(f.broker.deny_list_remove(&fp(1), EMAIL), Ok(true));
    let mut allowed = ask(&f.broker, fp(1), "mac", &reason_id("six"));
    assert_eq!(outcome(&mut allowed), None);
    let lines = audit_lines(&f.dir);
    assert!(lines.iter().any(|l| l["why"] == "deny-listed fingerprint"));
}

#[tokio::test]
async fn correlation_mismatch_or_missing_entry_denies() {
    let f = fixture();
    // Hook saw one query, the request carries another.
    f.broker.on_handshake(&fp(1), Some("mac"));
    f.broker
        .on_requested(&fp(1), &CredentialQuery::Id(reason_id("a")), "req-a");
    let (tx, mut rx) = oneshot::channel();
    f.broker
        .on_request(CredentialQuery::Id(reason_id("b")), fp(1), tx);
    assert_eq!(outcome(&mut rx), Some(false));

    // Hook saw another requester.
    f.broker
        .on_requested(&fp(2), &CredentialQuery::Id(reason_id("c")), "req-c");
    let (tx, mut rx) = oneshot::channel();
    f.broker
        .on_request(CredentialQuery::Id(reason_id("c")), fp(1), tx);
    assert_eq!(outcome(&mut rx), Some(false));

    // No hook entry at all.
    let (tx, mut rx) = oneshot::channel();
    f.broker
        .on_request(CredentialQuery::Id(reason_id("d")), fp(1), tx);
    assert_eq!(outcome(&mut rx), Some(false));
    assert!(waiting(&f.broker).is_empty());

    // The queue was cleared, so the next well-formed request lines up again.
    let mut ok = ask(&f.broker, fp(1), "mac", &reason_id("e"));
    assert_eq!(outcome(&mut ok), None);
    assert_eq!(waiting(&f.broker).len(), 1);
}

#[tokio::test]
async fn queued_requests_keep_their_own_ids() {
    let f = fixture();
    // Two hook entries before either request reaches the consumer.
    f.broker.on_handshake(&fp(1), Some("mac"));
    f.broker.on_handshake(&fp(2), Some("alpha"));
    let q1 = CredentialQuery::Id(reason_id("first"));
    let q2 = CredentialQuery::Id(reason_id("second"));
    f.broker.on_requested(&fp(1), &q1, "req-1");
    f.broker.on_requested(&fp(2), &q2, "req-2");
    let (tx1, _rx1) = oneshot::channel();
    let (tx2, _rx2) = oneshot::channel();
    f.broker.on_request(q1, fp(1), tx1);
    f.broker.on_request(q2, fp(2), tx2);
    let lines = audit_lines(&f.dir);
    let requests: Vec<(&str, &str)> = lines
        .iter()
        .filter(|l| l["event"] == "request")
        .map(|l| {
            (
                l["request_id"].as_str().unwrap_or(""),
                l["requester"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(requests, vec![("req-1", "mac"), ("req-2", "alpha")]);
}

#[tokio::test]
async fn new_pairing_is_pushed_and_audited_once() {
    let f = fixture();
    let _a = ask(&f.broker, fp(1), "mac", &reason_id("one"));
    let p = f.push.take();
    let pairing = p
        .iter()
        .find(|p| p.title == "New aac pairing: mac")
        .expect("pairing push");
    assert!(pairing.body.contains(&crate::util::fp_short(&fp(1))));
    let _b = ask(&f.broker, fp(1), "mac", &reason_id("two"));
    assert!(!f.push.take().iter().any(|p| p.title.contains("pairing")));
    let _c = ask(&f.broker, fp(1), "alpha", &reason_id("three"));
    assert!(
        f.push
            .take()
            .iter()
            .any(|p| p.title == "aac pairing changed: alpha")
    );
    let ov = f.broker.overview();
    assert_eq!(ov.pairings.len(), 1);
    assert_eq!(ov.pairings[0].name, "alpha");
    assert_eq!(events(&f.dir).iter().filter(|e| *e == "pairing").count(), 2);
}

#[tokio::test]
async fn a_handshake_alone_is_not_a_pairing() {
    let f = fixture();
    f.broker.on_handshake(&fp(7), Some("mac"));
    assert!(f.broker.overview().pairings.is_empty());
    assert!(f.push.take().is_empty());
}

#[tokio::test]
async fn too_many_waiting_are_denied() {
    let settings = Settings {
        max_waiting: 2,
        ..Settings::new(ORIGIN)
    };
    let f = fixture_with(temp_dir("cap"), settings);
    let mut a = ask(&f.broker, fp(1), "mac", &reason_id("a"));
    let mut b = ask(&f.broker, fp(1), "mac", &reason_id("b"));
    let mut c = ask(&f.broker, fp(1), "mac", &reason_id("c"));
    assert_eq!(
        (outcome(&mut a), outcome(&mut b), outcome(&mut c)),
        (None, None, Some(false))
    );
}

#[tokio::test]
async fn decisions_are_final() {
    let f = fixture();
    let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("one"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.deny(&id, EMAIL), Decision::Done);
    assert_eq!(outcome(&mut rx), Some(false));
    assert_eq!(f.broker.approve(&id, EMAIL, None), Decision::AlreadyDecided);
    assert_eq!(f.broker.deny(&id, EMAIL), Decision::AlreadyDecided);
    assert_eq!(
        f.broker
            .approve("0123456789abcdef0123456789abcdef", EMAIL, None),
        Decision::NotFound
    );
}

#[tokio::test]
async fn csrf_tokens_are_single_use_and_bound() {
    let f = fixture();
    let t = f.broker.issue_csrf("request:abc", EMAIL);
    assert!(!f.broker.take_csrf(&t, "request:abd", EMAIL));
    assert!(
        !f.broker.take_csrf(&t, "request:abc", EMAIL),
        "a failed check still spends it"
    );
    let t = f.broker.issue_csrf("request:abc", EMAIL);
    assert!(!f.broker.take_csrf(&t, "request:abc", "eve@example.com"));
    let t = f.broker.issue_csrf("request:abc", EMAIL);
    assert!(f.broker.take_csrf(&t, "request:abc", EMAIL));
    assert!(!f.broker.take_csrf(&t, "request:abc", EMAIL));
    assert!(!f.broker.take_csrf("nope", "request:abc", EMAIL));
}

#[tokio::test]
async fn failed_window_append_denies_once_then_recovers_without_restart() {
    let f = fixture();
    let mut first = ask(&f.broker, fp(1), "mac", &reason_id("open"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.approve(&id, EMAIL, Some(5)), Decision::Done);
    assert_eq!(outcome(&mut first), Some(true));
    f.broker.fail_next_audit();
    let mut denied = ask(&f.broker, fp(1), "mac", &reason_id("failed"));
    assert_eq!(outcome(&mut denied), Some(false));
    let mut next = ask(&f.broker, fp(1), "mac", &reason_id("retry"));
    assert_eq!(outcome(&mut next), Some(true));
    assert!(f.broker.audit_health().contains("yes"));
}

#[tokio::test]
async fn audit_log_and_pushes_hold_no_secret_and_no_hex_runs() {
    let f = fixture();
    let creds = crate::testutil::temp_dir("audit-creds");
    let marker = "collector-private-marker";
    crate::testutil::write_private(
        &creds.join("audit_otlp_headers"),
        format!("Authorization: {marker}").as_bytes(),
    );
    let sinks = crate::audit::Sinks::configure(
        "aac-broker",
        &creds,
        None,
        None,
        Some("https://example.com/v1/logs"),
    )
    .expect("configure");
    // Don't contact a collector in this test. Only the names reach startup.
    f.broker
        .audit("start", json!({"sinks":sinks.names()}))
        .expect("start");
    let mut rx = ask(&f.broker, fp(0xab), "mac", &reason_id("check"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.approve(&id, EMAIL, Some(5)), Decision::Done);
    assert_eq!(outcome(&mut rx), Some(true));
    drop(ask(&f.broker, fp(0xab), "mac", &reason_id("again")));
    drop(ask(&f.broker, fp(0xab), "mac", "unknown::x"));
    approved_event(
        &Hook::new(&f.broker),
        &fp(0xab),
        "req-x",
        &CredentialQuery::Id(ITEM.into()),
        Some(ITEM),
    )
    .await;
    f.broker.deny_list_add(&fp(0xab), EMAIL).expect("deny-list");
    let log = std::fs::read_to_string(f.dir.join(crate::audit::AUDIT_FILE)).expect("audit log");
    assert!(!log.contains(&f.secret));
    assert!(!log.contains(marker));
    assert!(!has_hex_run(&log, 64), "audit log holds a 64-hex run");
    for p in f.push.take() {
        assert!(!p.body.contains(&f.secret) && !p.title.contains(&f.secret));
        assert!(!p.body.contains(marker) && !p.title.contains(marker));
        assert!(!has_hex_run(&p.body, 64));
    }
}

fn lines_where(dir: &std::path::Path, key: &str, value: &str) -> Vec<serde_json::Value> {
    audit_lines(dir)
        .into_iter()
        .filter(|l| l[key] == value)
        .collect()
}

/// The review's scenario: alpha has a window open; a request that decrypts
/// under beta's PSK arrives with alpha's fingerprint (a compromised relay
/// plus a second PSK holder). It must not be released, and is denied.
#[tokio::test]
async fn relay_asserted_fingerprint_cannot_ride_another_psks_window() {
    let f = fixture();
    let alpha = fp(2);
    let mut first = ask(&f.broker, alpha, "alpha", &reason_id("deploy"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.approve(&id, EMAIL, Some(30)), Decision::Done);
    assert_eq!(outcome(&mut first), Some(true));
    assert_eq!(f.broker.overview().windows.len(), 1);
    f.push.take();

    let mut forged = ask(&f.broker, alpha, "beta", &reason_id("ride the window"));
    assert_eq!(outcome(&mut forged), Some(false), "not auto-released");
    assert!(waiting(&f.broker).is_empty(), "denied at once, not asked");
    assert!(lines_where(&f.dir, "event", "auto_release").is_empty());
    let denies = lines_where(&f.dir, "why", RENAMED);
    assert_eq!(denies.len(), 1, "one audit line for the denial");
    assert_eq!(denies[0]["requester"], "beta");
    let pairing = lines_where(&f.dir, "event", "pairing");
    assert!(pairing.iter().any(|l| l["was"] == "alpha"));
    let pushes = f.push.take();
    let push = pushes
        .iter()
        .find(|p| p.title == "aac pairing changed: beta")
        .expect("pushed");
    assert_eq!(push.priority, Priority::High);
    assert!(push.body.contains("denied"));
    // alpha's window is closed: the binding of that fingerprint is in doubt.
    assert!(f.broker.overview().windows.is_empty());
    assert!(!lines_where(&f.dir, "event", "window_revoke").is_empty());
}

/// Keyed by PSK as well as fingerprint: a window opened for one PSK never
/// releases to another, even if the pairing record already names the other.
#[tokio::test]
async fn window_only_releases_to_the_psk_it_was_opened_for() {
    let f = fixture();
    let who = fp(3);
    // fp(3) is paired as beta, but a window exists for (fp(3), alpha).
    drop(ask(&f.broker, who, "beta", &reason_id("pair")));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.deny(&id, EMAIL), Decision::Done);
    lock(&f.broker.inner).windows.insert(
        (who, "alpha".to_owned(), ITEM.to_owned()),
        Window {
            until: Instant::now() + Duration::from_secs(600),
            until_unix: unix_now() + 600,
            requester: "alpha".into(),
            by: EMAIL.into(),
        },
    );
    let mut rx = ask(&f.broker, who, "beta", &reason_id("other psk"));
    assert_eq!(outcome(&mut rx), None, "asked, not released");
    assert!(lines_where(&f.dir, "event", "auto_release").is_empty());
}

#[test]
fn evicted_pairing_cannot_be_revoked_from_an_old_page() {
    let f = fixture();
    let b = &f.broker;
    let hex = fp_hex(&fp(0));
    let rows: Vec<_> = (0..=255)
        .map(|n| {
            json!({
                "fp": fp_hex(&fp(n)), "name": "mac", "first_seen": 1, "last_seen": u64::from(n) + 1
            })
        })
        .collect();
    std::fs::write(
        f.dir.join(crate::persist::PAIRINGS_FILE),
        json!({"pairings": rows}).to_string(),
    )
    .expect("full history");
    lock(&b.inner).pairings = Pairings::load(&f.dir).expect("reload");
    let token = b.issue_csrf(&pairing_binding(true, &hex, Some("mac")), EMAIL);
    lock(&b.inner)
        .pairings
        .observe(&"01ab".repeat(16), "alpha", 300)
        .expect("evict");
    assert_eq!(b.change_pairing(&fp(0), EMAIL, true, &token), Ok(false));
    let ov = b.overview();
    assert_eq!(ov.pairings.len(), 256);
    assert!(!ov.pairings.iter().any(|p| p.fp_hex == hex));
    assert!(ov.deny_list.is_empty() && ov.deny_psks.is_empty());
}

#[tokio::test]
async fn deny_listed_psk_name_is_refused_under_a_new_fingerprint() {
    let dir = temp_dir("deny-psk");
    let f = fixture_with(dir.clone(), Settings::new(ORIGIN));
    drop(ask(&f.broker, fp(3), "beta", &reason_id("pair")));
    // Waiting from another fingerprint under the same PSK when the approver acts.
    let mut pending = ask(&f.broker, fp(6), "beta", &reason_id("pending"));
    let mut alpha = ask(&f.broker, fp(2), "alpha", &reason_id("unrelated"));
    assert_eq!(f.broker.deny_list_add(&fp(3), EMAIL), Ok(true));
    assert_eq!(
        outcome(&mut pending),
        Some(false),
        "its waiting request denied"
    );
    assert_eq!(outcome(&mut alpha), None, "other PSKs unaffected");

    // beta re-pairs under a fresh fingerprint: denied by name.
    let mut fresh = ask(&f.broker, fp(4), "beta", &reason_id("new key"));
    assert_eq!(outcome(&mut fresh), Some(false));
    assert_eq!(lines_where(&f.dir, "why", "deny-listed PSK name").len(), 1);
    let ov = f.broker.overview();
    assert_eq!(
        ov.deny_psks
            .iter()
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>(),
        vec!["beta"]
    );
    assert!(
        ov.pairings
            .iter()
            .filter(|p| p.name == "beta")
            .all(|p| p.deny_listed)
    );
    assert!(
        ov.pairings
            .iter()
            .filter(|p| p.name == "alpha")
            .all(|p| !p.deny_listed)
    );
    let line = lines_where(&f.dir, "event", "deny_list_add");
    assert_eq!(line[0]["psk"], "beta");
    drop(f);

    // Kept across a restart.
    let f = fixture_with(dir, Settings::new(ORIGIN));
    let mut later = ask(&f.broker, fp(5), "beta", &reason_id("after restart"));
    assert_eq!(outcome(&mut later), Some(false));
    // Un-deny is symmetric: the fingerprint and its PSK name come off together.
    assert_eq!(f.broker.deny_list_remove(&fp(3), EMAIL), Ok(true));
    let ov = f.broker.overview();
    assert!(ov.deny_list.is_empty() && ov.deny_psks.is_empty());
    let mut ok = ask(&f.broker, fp(5), "beta", &reason_id("allowed"));
    assert_eq!(outcome(&mut ok), None);
    assert_eq!(f.broker.deny_list_remove(&fp(3), EMAIL), Ok(false));
}

async fn approved_event(
    hook: &Hook,
    remote_identity: &IdentityFingerprint,
    request_id: &str,
    query: &CredentialQuery,
    credential_id: Option<&str>,
) {
    hook.write(AuditEvent::CredentialApproved {
        query,
        domain: None,
        remote_identity,
        request_id,
        credential_id,
        fields: ap_client::CredentialFieldSet {
            has_password: true,
            ..Default::default()
        },
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn listing_flood_is_summarised_without_hiding_releases() {
    use crate::identities::{Identity, IdentityGrant};
    use crate::permission::Permission;
    use crate::secret_grant::SecretService;
    use crate::secret_protocol::{ListQuery, Mapping, Release, SecretQuery};
    use zeroize::Zeroizing;

    struct Store;
    impl crate::bws::SecretSource for Store {
        fn fetch<'a>(
            &'a self,
            name: &'a str,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>>
        {
            assert_eq!(name, "TOKEN");
            Box::pin(async { Ok(Zeroizing::new("test-value".into())) })
        }
    }

    let f = fixture();
    let hook = Hook::new(&f.broker);
    let hash = "ab".repeat(32);
    let identity = Identity {
        name: "client".into(),
        hash: hash.clone(),
        grants: vec![IdentityGrant {
            two_person: false,
            step_up: false,
            secret: "TOKEN".into(),
            scope: None,
            permission: Permission::Always,
            readable: false,
            canary: None,
        }],
        bundles: vec![],
    };
    let service = SecretService::open(
        &f.dir,
        vec![identity],
        Arc::new(Store),
        f.push.clone(),
        ORIGIN,
        f.broker.audit_log(),
        Some(f.broker.canary_response(None)),
    )
    .expect("secret service");
    f.broker.set_identity_names(["client".into()]);
    f.broker.set_secret_service(service);
    let query = CredentialQuery::Id(
        secret_protocol::encode_list(&ListQuery {
            id_hash: hash.clone(),
        })
        .expect("listing"),
    );
    // Delay every send hook until more than the old 64-entry queue can hold.
    let mut pending = Vec::new();
    for n in 0..100 {
        let id = format!("listing-{n}");
        let reply = ask_query(&f.broker, fp(1), "client", query.clone(), &id)
            .await
            .expect("listing reply");
        assert!(reply.approved);
        pending.push((id, reply.credential_id));
    }
    for (n, (id, credential_id)) in pending.into_iter().enumerate() {
        approved_event(&hook, &fp(1), &id, &query, credential_id.as_deref()).await;
        if n == 25 || n == 75 {
            let release = CredentialQuery::Id(
                secret_protocol::encode(&SecretQuery {
                    release: Release::Secrets(vec![Mapping::same("TOKEN")]),
                    cmd: "cd".repeat(32),
                    nonce: format!("{n:032x}"),
                    id_hash: hash.clone(),
                    line: "tool".into(),
                    line_len: None,
                })
                .expect("release"),
            );
            let id = format!("release-{n}");
            let reply = ask_query(&f.broker, fp(1), "client", release.clone(), &id)
                .await
                .expect("release reply");
            assert!(reply.approved);
            approved_event(&hook, &fp(1), &id, &release, reply.credential_id.as_deref()).await;
        }
    }
    let releases = lines_where(&f.dir, "event", "release");
    assert_eq!(releases.len(), 2);
    assert_eq!(releases[0]["request_id"], "release-25");
    assert_eq!(releases[1]["request_id"], "release-75");
    assert_eq!(lines_where(&f.dir, "event", "secret_list").len(), 1);
    advance(THROTTLE_PERIOD).await;
    f.broker.housekeeping();
    f.broker.housekeeping();
    let summaries = lines_where(&f.dir, "event", "throttled");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0]["of"], "secret_list");
    assert_eq!(summaries[0]["why"], "secret_list");
    assert_eq!(summaries[0]["fingerprint"], fp_grouped(&fp(1)));
    assert_eq!(summaries[0]["count"], 99);
}

#[tokio::test(start_paused = true)]
async fn only_matching_listing_events_are_throttled() {
    use crate::secret_protocol::{LIST_CREDENTIAL_ID, LIST_PREFIX, PREFIX};
    let f = fixture();
    let hook = Hook::new(&f.broker);
    let listing = CredentialQuery::Id(format!("{LIST_PREFIX}query"));
    let release = CredentialQuery::Id(format!("{PREFIX}query"));
    for (id, query, credential_id) in [
        ("wrong-item", &listing, Some("boopie-secret")),
        ("wrong-query", &release, Some(LIST_CREDENTIAL_ID)),
        ("missing-item", &listing, None),
    ] {
        approved_event(&hook, &fp(1), id, query, credential_id).await;
    }
    assert_eq!(lines_where(&f.dir, "event", "release").len(), 3);
    assert!(lines_where(&f.dir, "event", "secret_list").is_empty());
    for who in [fp(1), fp(2)] {
        approved_event(&hook, &who, "listing", &listing, Some(LIST_CREDENTIAL_ID)).await;
    }
    assert_eq!(lines_where(&f.dir, "event", "secret_list").len(), 2);
    hook.write(AuditEvent::CredentialDenied {
        remote_identity: &fp(1),
        request_id: "denied-listing",
        query: &listing,
        domain: None,
        credential_id: Some(LIST_CREDENTIAL_ID),
    })
    .await;
    assert_eq!(lines_where(&f.dir, "event", "deny_sent").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn repeated_denials_share_the_audit_throttle_for_pushes() {
    let f = fixture();
    let who = fp(4);
    for _ in 0..20 {
        let mut rx = ask(&f.broker, who, "mac", "no-such-item::loop");
        assert_eq!(outcome(&mut rx), Some(false));
        // A missing request ID is a separate refusal key for the same fingerprint.
        let (tx, mut rx) = oneshot::channel();
        f.broker
            .on_request(CredentialQuery::Id(reason_id("loop")), who, tx);
        assert_eq!(outcome(&mut rx), Some(false));
    }
    let pushes = f.push.take();
    assert_eq!(
        pushes
            .iter()
            .filter(|p| p.body.starts_with("Denied at once"))
            .count(),
        1
    );
    assert_eq!(
        pushes
            .iter()
            .filter(|p| p.body.contains("could not match"))
            .count(),
        1
    );
    assert_eq!(lines_where(&f.dir, "event", "deny").len(), 2);

    advance(THROTTLE_PERIOD).await;
    let mut rx = ask(&f.broker, who, "mac", "no-such-item::loop");
    assert_eq!(outcome(&mut rx), Some(false));
    assert_eq!(f.push.take().len(), 1);
    assert_eq!(lines_where(&f.dir, "event", "throttled")[0]["count"], 20);
}

/// A looping requester can't rotate the history out: refusals are one line
/// per (fingerprint, reason) per minute plus a summary; requests are not.
#[tokio::test(start_paused = true)]
async fn refusal_flood_is_throttled_but_requests_are_not() {
    let f = fixture();
    let loud = fp(4);
    for n in 0..300 {
        let q = CredentialQuery::Id(format!("no-such-item::loop {n}"));
        let rid = format!("req-loop-{n}");
        let mut rx = ask_query(&f.broker, loud, "beta", q.clone(), &rid);
        assert_eq!(outcome(&mut rx), Some(false), "still denied: {n}");
        f.broker.on_sent(false, &loud, &rid, &q, None);
        if n % 100 == 0 {
            // Requests are never throttled.
            let _rx = ask(&f.broker, loud, "beta", &reason_id(&format!("real {n}")));
        }
    }
    // Another requester's first refusal is written.
    drop(ask(&f.broker, fp(5), "mac", "no-such-item::x"));
    let unknown = lines_where(&f.dir, "why", "unknown item");
    assert_eq!(unknown.len(), 2, "one line per fingerprint");
    assert_eq!(lines_where(&f.dir, "event", "deny_sent").len(), 1);
    assert_eq!(lines_where(&f.dir, "event", "request").len(), 3);

    // A minute on, the next refusal writes one summary instead.
    advance(Duration::from_secs(60)).await;
    drop(ask(&f.broker, loud, "beta", "no-such-item::after"));
    let summaries = lines_where(&f.dir, "event", "throttled");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0]["of"], "deny");
    assert_eq!(summaries[0]["why"], "unknown item");
    assert_eq!(summaries[0]["count"], 300);
    assert_eq!(lines_where(&f.dir, "why", "unknown item").len(), 3);

    // The flood stops: housekeeping writes what is still owed, once.
    advance(Duration::from_secs(61)).await;
    f.broker.housekeeping();
    let summaries = lines_where(&f.dir, "event", "throttled");
    let sent = summaries
        .iter()
        .find(|l| l["of"] == "deny_sent")
        .expect("deny_sent summary");
    assert_eq!(sent["count"], 299);
    f.broker.housekeeping();
    assert_eq!(
        lines_where(&f.dir, "event", "throttled").len(),
        summaries.len()
    );
    assert!(lines_where(&f.dir, "event", "throttled").len() <= 3);
}

/// At the cap, a flood of page loads evicts old tokens, never the one a
/// pending tap holds; tokens stay single-use and bound.
#[tokio::test]
async fn csrf_flood_keeps_a_pending_requests_tokens() {
    let f = fixture();
    let _rx = ask(&f.broker, fp(1), "mac", &reason_id("pending"));
    let id = waiting(&f.broker).pop().expect("waiting");
    let binding = format!("request:{id}");
    let tap = f.broker.issue_csrf(&binding, EMAIL);
    let oldest = f.broker.issue_csrf("deny:aa", EMAIL);
    for n in 0..(3 * MAX_CSRF) {
        f.broker.issue_csrf(&format!("deny:{n}"), EMAIL);
        assert!(lock(&f.broker.inner).csrf.len() <= MAX_CSRF);
    }
    assert!(
        !f.broker.take_csrf(&oldest, "deny:aa", EMAIL),
        "oldest evicted"
    );
    assert!(
        !f.broker.take_csrf(&tap, &binding, "eve@example.com"),
        "bound"
    );
    let tap = f.broker.issue_csrf(&binding, EMAIL);
    for n in 0..(3 * MAX_CSRF) {
        f.broker.issue_csrf(&format!("deny:{n}"), EMAIL);
    }
    assert!(
        f.broker.take_csrf(&tap, &binding, EMAIL),
        "pending tap survives"
    );
    assert!(!f.broker.take_csrf(&tap, &binding, EMAIL), "single use");

    // Only a pending request's tokens: still bounded, oldest go first.
    let first = f.broker.issue_csrf(&binding, EMAIL);
    for _ in 0..(2 * MAX_CSRF) {
        f.broker.issue_csrf(&binding, EMAIL);
    }
    assert!(lock(&f.broker.inner).csrf.len() <= MAX_CSRF);
    assert!(!f.broker.take_csrf(&first, &binding, EMAIL));
}

#[tokio::test]
async fn an_identity_psk_cannot_take_the_broker_item() {
    let f = fixture();
    f.broker.set_identity_names(["identity-a".into()]);
    let mut rx = ask(&f.broker, fp(1), "identity-a", &reason_id("the item"));
    assert_eq!(outcome(&mut rx), Some(false));
    assert!(f.broker.overview().windows.is_empty());
    assert!(waiting(&f.broker).is_empty());
    let mut rx = ask(&f.broker, fp(2), "mac", &reason_id("still works"));
    assert_eq!(outcome(&mut rx), None);
    assert_eq!(waiting(&f.broker).len(), 1);
}

// ---- revoke racing a release ----

type Pause = Arc<std::sync::Barrier>;

/// Stop the broker at `point`: the first barrier returns once it is there,
/// the second lets it go on.
fn pause_at(b: &Broker, point: &'static str) -> (Pause, Pause) {
    let here = Arc::new(std::sync::Barrier::new(2));
    let go = Arc::new(std::sync::Barrier::new(2));
    let (h, g) = (Arc::clone(&here), Arc::clone(&go));
    *lock(&b.race_hook) = Some(Arc::new(move |at| {
        if at == point {
            h.wait();
            g.wait();
        }
    }));
    (here, go)
}

fn no_pause(b: &Broker) {
    *lock(&b.race_hook) = None;
}

/// True if `fp` reaches the deny-list file within `wait`. Read from disk,
/// not through the broker, so a lock the broker holds cannot block it.
fn deny_listed_on_disk(dir: &Path, fp: &IdentityFingerprint, wait: Duration) -> bool {
    let hex = fp_hex(fp);
    let end = std::time::Instant::now() + wait;
    loop {
        let text = std::fs::read_to_string(dir.join(crate::persist::DENY_FILE)).unwrap_or_default();
        if text.contains(&hex) {
            return true;
        }
        if std::time::Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[tokio::test]
async fn kill_switch_fences_manual_and_window_replies_before_the_relay_poll() {
    use crate::admin_api::SwitchAction;
    use crate::console::{Console, OpenOpts, TrustConfig};
    let shared = temp_dir("switch");
    let mut opts = OpenOpts::new(ORIGIN, "proxy");
    opts.control_directory = Some(shared.clone());
    let console = Console::open(
        TrustConfig::parse(br#"{"vaults":[]}"#).expect("config"),
        &temp_dir("console"),
        &temp_dir("credentials"),
        opts,
    )
    .expect("console");
    let mut settings = Settings::new(ORIGIN);
    settings.control_directory = Some(shared);
    let f = fixture_with(temp_dir("broker"), settings);
    for window in [false, true] {
        let b = &f.broker;
        assert!(b.new_session());
        let mut first = ask(b, fp(1), "agent", &reason_id("first"));
        let id = waiting(b).pop().expect("request");
        if window {
            assert_eq!(b.approve(&id, EMAIL, Some(5)), Decision::Done);
            assert_eq!(outcome(&mut first), Some(true));
        }
        let mut parked = ask(b, fp(2), "other", &reason_id("pending"));
        let point = if window {
            "window:before-send"
        } else {
            "approve:before-send"
        };
        let (here, go) = pause_at(b, point);
        let sender = b.clone();
        let task = std::thread::spawn(move || {
            if window {
                let mut second = ask(&sender, fp(1), "agent", &reason_id("again"));
                assert_eq!(outcome(&mut second), Some(false));
            } else {
                assert_ne!(sender.approve(&id, EMAIL, Some(5)), Decision::Done);
            }
        });
        here.wait();
        console
            .kill_switch(SwitchAction::On, None, EMAIL)
            .await
            .expect("pause");
        console
            .kill_switch(SwitchAction::Off, None, EMAIL)
            .await
            .expect("resume");
        go.wait();
        task.join().expect("join");
        no_pause(b);
        assert!(!b.relay_current());
        assert_eq!(outcome(&mut parked), Some(false));
        if !window {
            assert_eq!(outcome(&mut first), Some(false));
        }
        assert!(b.overview().windows.is_empty());
        assert!(waiting(b).is_empty());
        assert!(lock(&b.inner).session_names.is_empty());
    }
    let log = std::fs::read_to_string(f.dir.join("audit.log")).expect("audit");
    assert!(!log.contains(&f.secret));
    assert!(!format!("{:?}", f.push.take()).contains(&f.secret));
}

/// An approval stopped between its deny-list check and the send. A revoke
/// started meanwhile cannot land until the credential is out, so the release
/// is wholly before the revoke, and the revoke then closes its window.
#[tokio::test]
async fn a_revoke_cannot_land_between_the_approval_check_and_the_send() {
    let f = fixture();
    let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("deploy"));
    let id = waiting(&f.broker).pop().expect("waiting");
    let (here, go) = pause_at(&f.broker, "approve:before-send");
    let b = Arc::clone(&f.broker);
    let approver = std::thread::spawn(move || b.approve(&id, EMAIL, Some(5)));
    here.wait();
    let b = Arc::clone(&f.broker);
    let revoker = std::thread::spawn(move || b.deny_list_add(&fp(1), EMAIL));
    let landed = deny_listed_on_disk(&f.dir, &fp(1), Duration::from_millis(200));
    go.wait();
    assert_eq!(approver.join().expect("approver"), Decision::Done);
    assert_eq!(revoker.join().expect("revoker"), Ok(true));
    no_pause(&f.broker);
    assert!(!landed, "the revoke landed between the check and the send");
    assert_eq!(outcome(&mut rx), Some(true));

    assert!(f.broker.overview().windows.is_empty());
    let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("again"));
    assert_eq!(outcome(&mut rx), Some(false));
    let ev = events(&f.dir);
    let at = |e: &str| ev.iter().position(|x| x == e).expect(e);
    assert!(at("approve") < at("deny_list_add"));
}

/// A tap already on its way when the revoke lands releases nothing.
#[tokio::test]
async fn a_revoke_during_an_approval_in_flight_blocks_the_release() {
    let f = fixture();
    let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("deploy"));
    let id = waiting(&f.broker).pop().expect("waiting");
    let (here, go) = pause_at(&f.broker, "approve:before-check");
    let b = Arc::clone(&f.broker);
    let approver = std::thread::spawn(move || b.approve(&id, EMAIL, Some(5)));
    here.wait();
    assert_eq!(f.broker.deny_list_add(&fp(1), EMAIL), Ok(true));
    go.wait();
    assert_eq!(approver.join().expect("approver"), Decision::AlreadyDecided);
    no_pause(&f.broker);
    assert_eq!(outcome(&mut rx), Some(false));
    assert!(f.broker.overview().windows.is_empty());
    assert!(!events(&f.dir).iter().any(|e| e == "approve"));
}

/// The same for a release under a window: stopped between the window check
/// and the send, a revoke cannot land in between.
#[tokio::test]
async fn a_revoke_cannot_land_between_the_window_check_and_the_send() {
    let f = fixture();
    let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("first"));
    let id = waiting(&f.broker).pop().expect("waiting");
    assert_eq!(f.broker.approve(&id, EMAIL, Some(5)), Decision::Done);
    assert_eq!(outcome(&mut rx), Some(true));

    let (here, go) = pause_at(&f.broker, "window:before-send");
    let b = Arc::clone(&f.broker);
    let requester = std::thread::spawn(move || {
        let mut rx = ask(&b, fp(1), "mac", &reason_id("second"));
        outcome(&mut rx)
    });
    here.wait();
    let b = Arc::clone(&f.broker);
    let revoker = std::thread::spawn(move || b.deny_list_add(&fp(1), EMAIL));
    let landed = deny_listed_on_disk(&f.dir, &fp(1), Duration::from_millis(200));
    go.wait();
    assert_eq!(requester.join().expect("requester"), Some(true));
    assert_eq!(revoker.join().expect("revoker"), Ok(true));
    no_pause(&f.broker);
    assert!(
        !landed,
        "the revoke landed between the window check and the send"
    );

    assert!(f.broker.overview().windows.is_empty());
    let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("third"));
    assert_eq!(outcome(&mut rx), Some(false));
}

/// The gate secret grants send through: a revoke started while a release
/// runs under it cannot land until that release is done, and none runs after.
#[test]
fn a_revoke_cannot_land_inside_a_secret_release() {
    let f = fixture();
    f.broker.set_identity_names(["identity-a".into()]);
    assert!(!f.broker.confirm_pairing(&fp(1), "identity-a"));
    let here = Arc::new(std::sync::Barrier::new(2));
    let go = Arc::new(std::sync::Barrier::new(2));
    let (h, g) = (Arc::clone(&here), Arc::clone(&go));
    let b = Arc::clone(&f.broker);
    let sender = std::thread::spawn(move || {
        b.release_unless_psk_denied("identity-a", &mut || {
            h.wait();
            g.wait();
        })
    });
    here.wait();
    let b = Arc::clone(&f.broker);
    let revoker = std::thread::spawn(move || b.deny_list_add(&fp(1), EMAIL));
    let landed = deny_listed_on_disk(&f.dir, &fp(1), Duration::from_millis(200));
    go.wait();
    assert!(sender.join().expect("sender"));
    assert_eq!(revoker.join().expect("revoker"), Ok(true));
    assert!(!landed, "the revoke landed inside the release");

    let mut ran = false;
    assert!(
        !f.broker
            .release_unless_psk_denied("identity-a", &mut || ran = true)
    );
    assert!(!ran);
}

/// A tap that waits on `inner` until past the deadline is late, even though
/// the expiry timer has not run: it releases nothing and opens no window.
#[tokio::test]
async fn an_approval_that_waits_past_the_deadline_expires() {
    let mut settings = Settings::new(ORIGIN);
    settings.expiry = Duration::from_millis(300);
    settings.reminder = Duration::from_millis(250);
    let f = fixture_with(temp_dir("broker"), settings);
    let mut rx = ask(&f.broker, fp(1), "mac", &reason_id("deploy"));
    let id = waiting(&f.broker).pop().expect("waiting");
    let (here, go) = pause_at(&f.broker, "approve:before-check");
    let b = Arc::clone(&f.broker);
    let approver = std::thread::spawn(move || b.approve(&id, EMAIL, Some(5)));
    here.wait();
    // Hold `inner` across the deadline. This test never yields to the
    // runtime, so the expiry timer cannot run meanwhile.
    let held = lock(&f.broker.inner);
    go.wait();
    std::thread::sleep(Duration::from_millis(400));
    drop(held);
    assert_eq!(approver.join().expect("approver"), Decision::Expired);
    no_pause(&f.broker);
    assert_eq!(outcome(&mut rx), Some(false));
    assert!(f.broker.overview().windows.is_empty());
    let lines = audit_lines(&f.dir);
    assert!(!lines.iter().any(|l| l["event"] == "approve"));
    assert!(
        lines
            .iter()
            .any(|l| l["event"] == "expire" && l["via"] == "late tap")
    );
}
