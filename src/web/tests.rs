use aac_broker_server::server::body::{BoxBody, RequestBody};
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use tokio::time::{Duration, advance};
use tower::ServiceExt;

use super::*;
use crate::broker::tests::{
    EMAIL, Fixture, ITEM, ORIGIN, ask, fixture, fp, outcome, reason_id, settle, waiting,
};

fn empty_body() -> RequestBody {
    RequestBody::new(Empty::<Bytes>::new())
}

fn string_body(s: &str) -> RequestBody {
    RequestBody::new(Full::new(Bytes::from(s.to_owned())))
}

async fn send(f: &Fixture, req: Request<RequestBody>) -> Response<BoxBody> {
    router(Arc::clone(&f.broker))
        .oneshot(req)
        .await
        .expect("infallible")
}

fn get(path: &str, email: Option<&str>) -> Request<RequestBody> {
    let mut b = Request::builder().method("GET").uri(path);
    if let Some(e) = email {
        b = b.header(APPROVER_HEADER, e);
    }
    b.body(empty_body()).expect("request")
}

fn post(
    path: &str,
    email: Option<&str>,
    origin: Option<&str>,
    site: Option<&str>,
    body: &str,
) -> Request<RequestBody> {
    let mut b = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(e) = email {
        b = b.header(APPROVER_HEADER, e);
    }
    if let Some(o) = origin {
        b = b.header(header::ORIGIN, o);
    }
    if let Some(s) = site {
        b = b.header("sec-fetch-site", s);
    }
    b.body(string_body(body)).expect("request")
}

fn good_post(path: &str, body: &str) -> Request<RequestBody> {
    post(path, Some(EMAIL), Some(ORIGIN), Some("same-origin"), body)
}

async fn text(resp: Response<BoxBody>) -> String {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

/// The CSRF token of the form posting to `action`.
fn csrf_for(html: &str, action: &str) -> String {
    let start = html
        .find(&format!("action=\"{action}\""))
        .expect("form present");
    let rest = &html[start..];
    let v =
        rest.find("name=\"csrf\" value=\"").expect("csrf input") + "name=\"csrf\" value=\"".len();
    rest[v..rest[v..].find('"').expect("closing quote") + v].to_owned()
}

fn assert_security_headers(resp: &Response<BoxBody>, what: &str) {
    let h = resp.headers();
    let csp = h
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "{what}: CSP {csp:?}"
    );
    assert_eq!(
        h.get(header::X_FRAME_OPTIONS).map(|v| v.as_bytes()),
        Some(&b"DENY"[..]),
        "{what}"
    );
    assert_eq!(
        h.get(header::CACHE_CONTROL).map(|v| v.as_bytes()),
        Some(&b"no-store"[..]),
        "{what}"
    );
    // "no-referrer" makes browsers send `Origin: null` on the page's own POSTs,
    // which the exact-Origin check refuses: every tap failed (2026-12-13).
    assert_eq!(
        h.get(header::REFERRER_POLICY).map(|v| v.as_bytes()),
        Some(&b"same-origin"[..]),
        "{what}"
    );
    assert!(
        h.get("x-amzn-errortype").is_none(),
        "{what}: x-amzn-errortype must be stripped"
    );
}

async fn waiting_request(f: &Fixture) -> (String, crate::broker::tests::ReplyRx) {
    let rx = ask(&f.broker, fp(1), "mac", &reason_id("web test"));
    let id = waiting(&f.broker).pop().expect("waiting");
    (id, rx)
}

async fn approve_token(f: &Fixture, id: &str) -> String {
    let resp = send(f, get(&format!("/r/{id}"), Some(EMAIL))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    csrf_for(&text(resp).await, &format!("/r/{id}/approve"))
}

#[tokio::test]
async fn missing_approver_email_is_refused_everywhere_but_healthz() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    let token = approve_token(&f, &id).await;
    let approve = format!("/r/{id}/approve");
    let body = format!("csrf={token}&mode=once");
    for email in [None, Some(""), Some("   ")] {
        for req in [
            get("/", email),
            get(&format!("/r/{id}"), email),
            post(&approve, email, Some(ORIGIN), Some("same-origin"), &body),
        ] {
            let resp = send(&f, req).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "email {email:?}");
            assert_security_headers(&resp, "no approver");
        }
    }
    // Two approver headers are refused too.
    let req = Request::builder()
        .uri("/")
        .header(APPROVER_HEADER, EMAIL)
        .header(APPROVER_HEADER, "eve@example.com")
        .body(empty_body())
        .expect("request");
    assert_eq!(send(&f, req).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(outcome(&mut rx), None, "nothing decided");

    let resp = send(&f, get("/healthz", None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_security_headers(&resp, "healthz");
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.as_bytes()),
        Some(TEXT_CT.as_bytes())
    );
    assert_eq!(text(resp).await, "relay connected: no\n");
    f.broker.set_relay_up(true);
    assert_eq!(
        text(send(&f, get("/healthz", None)).await).await,
        "relay connected: yes\n"
    );
}

#[tokio::test]
async fn post_needs_exact_origin_same_origin_fetch_and_a_fresh_bound_token() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    let (other_id, mut other_rx) = {
        let rx = ask(&f.broker, fp(2), "alpha", &reason_id("other"));
        let id2 = waiting(&f.broker)
            .into_iter()
            .find(|w| *w != id)
            .expect("second request");
        (id2, rx)
    };
    let token = approve_token(&f, &id).await;
    let approve = format!("/r/{id}/approve");
    let body = format!("csrf={token}&mode=once");

    let refused = [
        post(&approve, Some(EMAIL), None, Some("same-origin"), &body),
        post(
            &approve,
            Some(EMAIL),
            Some("https://other.example.com"),
            Some("same-origin"),
            &body,
        ),
        post(
            &approve,
            Some(EMAIL),
            Some("https://aac.example.com.evil.example"),
            Some("same-origin"),
            &body,
        ),
        post(
            &approve,
            Some(EMAIL),
            Some("http://aac.example.com"),
            Some("same-origin"),
            &body,
        ),
        post(
            &approve,
            Some(EMAIL),
            Some("null"),
            Some("same-origin"),
            &body,
        ),
        post(&approve, Some(EMAIL), Some(ORIGIN), None, &body),
        post(
            &approve,
            Some(EMAIL),
            Some(ORIGIN),
            Some("same-site"),
            &body,
        ),
        post(
            &approve,
            Some(EMAIL),
            Some(ORIGIN),
            Some("cross-site"),
            &body,
        ),
    ];
    for (n, req) in refused.into_iter().enumerate() {
        let resp = send(&f, req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "case {n}");
        assert_security_headers(&resp, "refused post");
    }
    assert_eq!(outcome(&mut rx), None);

    // No token, a made-up token, another request's token, another approver's token.
    let no_token = send(&f, good_post(&approve, "mode=once")).await;
    assert!(no_token.status().is_client_error());
    let made_up = send(
        &f,
        good_post(&approve, &format!("csrf={}&mode=once", "ab".repeat(24))),
    )
    .await;
    assert_eq!(made_up.status(), StatusCode::FORBIDDEN);
    assert_security_headers(&made_up, "bad csrf");
    assert_eq!(
        made_up
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.as_bytes()),
        Some(HTML_CT.as_bytes())
    );
    assert!(text(made_up).await.contains("This form has expired"));

    let other_token = approve_token(&f, &other_id).await;
    let cross = send(
        &f,
        good_post(&approve, &format!("csrf={other_token}&mode=once")),
    )
    .await;
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    let eve_token = f
        .broker
        .issue_csrf(&format!("request:{id}"), "eve@example.com");
    let eve = send(
        &f,
        good_post(&approve, &format!("csrf={eve_token}&mode=once")),
    )
    .await;
    assert_eq!(eve.status(), StatusCode::FORBIDDEN);
    assert_eq!(outcome(&mut rx), None);

    // The refusals above happened before the handler, so the real token is unspent.
    let ok = send(&f, good_post(&approve, &body)).await;
    assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    assert_security_headers(&ok, "approve redirect");
    assert_eq!(
        ok.headers().get(header::LOCATION).map(|v| v.as_bytes()),
        Some(format!("/r/{id}").as_bytes())
    );
    assert_eq!(outcome(&mut rx), Some(true));

    // Single use.
    let again = send(&f, good_post(&approve, &body)).await;
    assert_eq!(again.status(), StatusCode::FORBIDDEN);
    assert_eq!(outcome(&mut other_rx), None);
}

#[tokio::test]
async fn post_approve_with_accept_text_html_returns_303() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    let token = approve_token(&f, &id).await;
    let req = Request::builder()
        .method("POST")
        .uri(format!("/r/{id}/approve"))
        .header(APPROVER_HEADER, EMAIL)
        .header(header::ORIGIN, ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded;charset=UTF-8",
        )
        .header(header::ACCEPT, "text/html")
        .body(string_body(&format!("csrf={token}&mode=once")))
        .expect("request");
    let resp = send(&f, req).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_security_headers(&resp, "accept text/html approve");
    assert_eq!(
        resp.headers().get(header::LOCATION).map(|v| v.as_bytes()),
        Some(format!("/r/{id}").as_bytes())
    );
    assert_eq!(outcome(&mut rx), Some(true));
}

#[tokio::test]
async fn state_changes_are_post_only() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    for (method, path) in [
        ("GET", format!("/r/{id}/approve")),
        ("GET", format!("/r/{id}/deny")),
        ("PUT", format!("/r/{id}/approve")),
        ("DELETE", format!("/r/{id}")),
        ("PATCH", "/deny-list/add".to_string()),
        ("POST", "/healthz".to_string()),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(&path)
            .header(APPROVER_HEADER, EMAIL)
            .header(header::ORIGIN, ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .body(empty_body())
            .expect("request");
        let resp = send(&f, req).await;
        assert_eq!(
            resp.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path}"
        );
        assert_security_headers(&resp, "405");
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .map(|v| v.as_bytes()),
            Some(HTML_CT.as_bytes())
        );
    }
    assert_eq!(outcome(&mut rx), None);
}

#[tokio::test]
async fn head_requests_preserve_status_and_headers_with_empty_body() {
    let f = fixture();
    let (id, _rx) = waiting_request(&f).await;

    let req = Request::builder()
        .method("HEAD")
        .uri("/healthz")
        .header(header::ACCEPT, "text/html")
        .body(empty_body())
        .expect("request");
    let resp = send(&f, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_security_headers(&resp, "HEAD /healthz");
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.as_bytes()),
        Some(TEXT_CT.as_bytes())
    );
    assert!(text(resp).await.is_empty());

    let req = Request::builder()
        .method("HEAD")
        .uri("/")
        .header(APPROVER_HEADER, EMAIL)
        .body(empty_body())
        .expect("request");
    let resp = send(&f, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_security_headers(&resp, "HEAD /");
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.as_bytes()),
        Some(HTML_CT.as_bytes())
    );
    assert!(text(resp).await.is_empty());

    let req = Request::builder()
        .method("HEAD")
        .uri(format!("/r/{id}/approve"))
        .header(APPROVER_HEADER, EMAIL)
        .body(empty_body())
        .expect("request");
    let resp = send(&f, req).await;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_security_headers(&resp, "HEAD POST-only");
    assert!(text(resp).await.is_empty());
}

#[tokio::test]
async fn body_over_limit_returns_413_html() {
    let f = fixture();
    let (id, _rx) = waiting_request(&f).await;
    let oversized = "a".repeat(MAX_BODY + 1);
    let resp = send(&f, good_post(&format!("/r/{id}/approve"), &oversized)).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_security_headers(&resp, "413");
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.as_bytes()),
        Some(HTML_CT.as_bytes())
    );
    assert!(text(resp).await.contains("Request too large."));
}

struct PendingBody;

impl http_body::Body for PendingBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_post_body_times_out_with_408_html() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    let req = Request::builder()
        .method("POST")
        .uri(format!("/r/{id}/approve"))
        .header(APPROVER_HEADER, EMAIL)
        .header(header::ORIGIN, ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(RequestBody::new(PendingBody))
        .expect("request");

    let start = tokio::time::Instant::now();
    let resp = send(&f, req).await;
    assert!(
        start.elapsed() >= BODY_READ_TIMEOUT,
        "expected timeout after {BODY_READ_TIMEOUT:?}, got {:?}",
        start.elapsed()
    );
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert_security_headers(&resp, "408");
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.as_bytes()),
        Some(HTML_CT.as_bytes())
    );
    assert!(text(resp).await.contains("Request timeout."));
    assert_eq!(outcome(&mut rx), None);
}

#[tokio::test]
async fn every_response_has_the_security_headers() {
    let f = fixture();
    let (id, _rx) = waiting_request(&f).await;
    let cases = [
        get("/", Some(EMAIL)),
        get(&format!("/r/{id}"), Some(EMAIL)),
        get("/r/0123456789abcdef0123456789abcdef", Some(EMAIL)),
        get("/r/not-an-id", Some(EMAIL)),
        get("/nope", Some(EMAIL)),
        get("/healthz", None),
        get("/", None),
        good_post(&format!("/r/{id}/approve"), "csrf=x&mode=window&minutes=0"),
        good_post("/deny-list/add", "csrf=x&fp=zz"),
    ];
    for req in cases {
        let path = req.uri().path().to_owned();
        let resp = send(&f, req).await;
        assert_security_headers(&resp, &path);
    }
}

#[tokio::test(start_paused = true)]
async fn a_tap_after_expiry_is_a_no_op_shown_expired() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    let token = approve_token(&f, &id).await;
    advance(Duration::from_secs(101)).await;
    settle().await;
    let resp = send(
        &f,
        good_post(
            &format!("/r/{id}/approve"),
            &format!("csrf={token}&mode=once"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(outcome(&mut rx), Some(false));
    let page = text(send(&f, get(&format!("/r/{id}"), Some(EMAIL))).await).await;
    assert!(page.contains("Expired: nothing was released"));
    assert!(!page.contains(&format!("action=\"/r/{id}/approve\"")));
}

#[tokio::test]
async fn bad_window_minutes_are_refused_without_spending_the_token() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    let token = approve_token(&f, &id).await;
    let approve = format!("/r/{id}/approve");
    for minutes in ["0", "121", "abc", "", "-5"] {
        let resp = send(
            &f,
            good_post(
                &approve,
                &format!("csrf={token}&mode=window&minutes={minutes}"),
            ),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "minutes {minutes:?}"
        );
    }
    let resp = send(
        &f,
        good_post(&approve, &format!("csrf={token}&mode=window&minutes=120")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(outcome(&mut rx), Some(true));
    assert_eq!(f.broker.overview().windows.len(), 1);
}

#[tokio::test]
async fn deny_button_denies() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    let page = text(send(&f, get(&format!("/r/{id}"), Some(EMAIL))).await).await;
    let token = csrf_for(&page, &format!("/r/{id}/deny"));
    let resp = send(
        &f,
        good_post(&format!("/r/{id}/deny"), &format!("csrf={token}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(outcome(&mut rx), Some(false));
}

#[tokio::test]
async fn index_lists_pairings_and_windows_and_their_forms_work() {
    let f = fixture();
    let (id, mut rx) = waiting_request(&f).await;
    let token = approve_token(&f, &id).await;
    let resp = send(
        &f,
        good_post(
            &format!("/r/{id}/approve"),
            &format!("csrf={token}&mode=window&minutes=15"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(outcome(&mut rx), Some(true));

    let page = text(send(&f, get("/", Some(EMAIL))).await).await;
    let fp_hex = crate::util::fp_hex(&fp(1));
    assert!(page.contains(&fp_hex), "pairing fingerprint listed");
    assert!(page.contains("mac"));
    assert!(page.contains("PSKs issued: mac, alpha"));
    assert!(page.contains("Relay: not connected"));

    let revoke = csrf_for(&page, "/windows/revoke");
    let resp = send(
        &f,
        good_post(
            "/windows/revoke",
            &format!("csrf={revoke}&fp={fp_hex}&item={ITEM}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(f.broker.overview().windows.is_empty());

    let page = text(send(&f, get("/", Some(EMAIL))).await).await;
    let deny = csrf_for(&page, "/deny-list/add");
    // A token for one fingerprint can't deny-list another.
    let other = crate::util::fp_hex(&fp(2));
    let resp = send(
        &f,
        good_post("/deny-list/add", &format!("csrf={deny}&fp={other}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let page = text(send(&f, get("/", Some(EMAIL))).await).await;
    let deny = csrf_for(&page, "/deny-list/add");
    let resp = send(
        &f,
        good_post("/deny-list/add", &format!("csrf={deny}&fp={fp_hex}")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let mut refused = ask(&f.broker, fp(1), "mac", &reason_id("after deny-list"));
    assert_eq!(outcome(&mut refused), Some(false));
    let page = text(send(&f, get("/", Some(EMAIL))).await).await;
    assert!(page.contains("(deny-listed)"));

    // The PSK name went on the deny-list too: shown, and a new fingerprint
    // under it is refused until the name alone is allowed again.
    assert!(page.contains("Deny-listed PSK names"));
    let mut moved = ask(&f.broker, fp(3), "mac", &reason_id("new fingerprint"));
    assert_eq!(outcome(&mut moved), Some(false));
    let allow = csrf_for(&page, "/deny-list/remove-psk");
    let resp = send(
        &f,
        good_post("/deny-list/remove-psk", &format!("csrf={allow}&psk=alpha")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "token bound to mac");
    let page = text(send(&f, get("/", Some(EMAIL))).await).await;
    let allow = csrf_for(&page, "/deny-list/remove-psk");
    let resp = send(
        &f,
        good_post("/deny-list/remove-psk", &format!("csrf={allow}&psk=mac")),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(f.broker.overview().deny_psks.is_empty());
    let mut back = ask(&f.broker, fp(4), "mac", &reason_id("allowed again"));
    assert_eq!(outcome(&mut back), None);
    // fp(1) itself stays deny-listed.
    let mut still = ask(&f.broker, fp(1), "mac", &reason_id("still listed"));
    assert_eq!(outcome(&mut still), Some(false));
}

#[tokio::test]
async fn secret_grant_routes_use_the_same_gate() {
    let f = fixture();
    let id = "0123456789abcdef0123456789abcdef";
    let resp = send(&f, get(&format!("/g/{id}"), None)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_security_headers(&resp, "grant get");
    let resp = send(
        &f,
        post(
            &format!("/g/{id}/approve"),
            Some(EMAIL),
            None,
            Some("same-origin"),
            "csrf=x",
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_security_headers(&resp, "grant post");
    let resp = send(&f, get(&format!("/g/{id}"), Some(EMAIL))).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let page = text(send(&f, get("/", Some(EMAIL))).await).await;
    assert!(!page.contains("Secret grants"));
}

#[test]
fn the_grant_page_shows_the_command_and_the_full_digest() {
    let f = fixture();
    let digest = "ab".repeat(32);
    let view = crate::secret_grant::GrantView {
        id: "0123456789abcdef0123456789abcdef".into(),
        identity: "identity-a".into(),
        names: vec!["FOO".into()],
        command_sha256: digest.clone(),
        command_line: "tool --flag <in>".into(),
        status: "pending".into(),
        secs_left: 90,
        by: String::new(),
    };
    let html = super::render_grant(&f.broker, &view, EMAIL);
    assert!(html.contains("tool --flag &lt;in&gt;"));
    assert!(html.contains(&digest));
    assert!(!html.contains("ababcdabcdabcdab…"));
}

#[tokio::test]
async fn page_escapes_requester_text() {
    let f = fixture();
    let _rx = ask(
        &f.broker,
        fp(1),
        "mac",
        &reason_id("<script>alert(1)</script> & \"x\""),
    );
    let id = waiting(&f.broker).pop().expect("waiting");
    let page = text(send(&f, get(&format!("/r/{id}"), Some(EMAIL))).await).await;
    assert!(!page.contains("<script>"));
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;x&quot;"));
}

struct EmptySource;

impl crate::bws::SecretSource for EmptySource {
    fn fetch<'a>(
        &'a self,
        _name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<zeroize::Zeroizing<String>, String>> + Send + 'a>> {
        Box::pin(async { Err("unused".into()) })
    }
}

fn with_identities(f: &Fixture) {
    let svc = crate::secret_grant::SecretService::open(
        &f.dir,
        crate::identities::Store::memory(Vec::new()),
        Arc::new(EmptySource),
        Arc::clone(&f.push) as Arc<dyn crate::push::Notifier>,
        ORIGIN,
    )
    .expect("identities");
    f.broker.set_secret_service(svc);
}

#[tokio::test]
async fn minting_an_identity_needs_the_gate_and_shows_the_token_once() {
    let f = fixture();
    with_identities(&f);
    let index = text(send(&f, get("/", Some(EMAIL))).await).await;
    assert!(index.contains("Mint an identity"));
    let csrf = csrf_for(&index, "/identities/mint");
    let body = format!("csrf={csrf}&name=ci&secret=NPM_TOKEN&permission=approval");

    for req in [
        post(
            "/identities/mint",
            None,
            Some(ORIGIN),
            Some("same-origin"),
            &body,
        ),
        post(
            "/identities/mint",
            Some(EMAIL),
            None,
            Some("same-origin"),
            &body,
        ),
        post("/identities/mint", Some(EMAIL), Some(ORIGIN), None, &body),
        post(
            "/identities/mint",
            Some(EMAIL),
            Some(ORIGIN),
            Some("cross-site"),
            &body,
        ),
        good_post(
            "/identities/mint",
            "csrf=not-a-token&name=ci&secret=NPM_TOKEN&permission=approval",
        ),
    ] {
        let resp = send(&f, req).await;
        assert!(
            resp.status() == StatusCode::FORBIDDEN || resp.status() == StatusCode::BAD_REQUEST,
            "mint must be refused, got {}",
            resp.status()
        );
    }

    let minted = send(&f, good_post("/identities/mint", &body)).await;
    assert_eq!(minted.status(), StatusCode::SEE_OTHER);
    let loc = minted
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("location")
        .to_owned();
    assert!(loc.starts_with("/identities/token/"));
    assert!(!loc.contains("boopie_pat_"));
    let redirect_body = text(minted).await;
    assert!(!redirect_body.contains("boopie_pat_"));

    let hidden = text(send(&f, get(&loc, Some("other@example.com"))).await).await;
    assert!(!hidden.contains("boopie_pat_"));

    let once = text(send(&f, get(&loc, Some(EMAIL))).await).await;
    let token = once
        .split("<code>")
        .nth(1)
        .and_then(|rest| rest.split("</code>").next())
        .expect("token")
        .to_owned();
    assert!(token.starts_with("boopie_pat_"));
    assert!(token.contains(f.broker.fingerprint_hex()));

    let again = text(send(&f, get(&loc, Some(EMAIL))).await).await;
    assert!(!again.contains(&token));
    assert!(!again.contains("boopie_pat_"));

    let listed = text(send(&f, get("/", Some(EMAIL))).await).await;
    assert!(listed.contains("ci"));
    assert!(listed.contains("NPM_TOKEN"));
    assert!(!listed.contains(&token));

    let audit = std::fs::read_to_string(f.dir.join(crate::audit::AUDIT_FILE)).expect("audit");
    assert!(audit.contains("identity_mint"));
    assert!(audit.contains("ci"));
    assert!(!audit.contains(&token));
    assert!(!audit.contains("boopie_pat_"));
}
