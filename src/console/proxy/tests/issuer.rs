//! Wire tests: the listener plays both an issuer and an echoing API. Accept
//! each connection explicitly so extra calls, redirects or retries fail.
use super::*;
use crate::util::{rfc3339, unix_now};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rsa::{
    RsaPrivateKey,
    pkcs1::EncodeRsaPrivateKey,
    pkcs1v15::{Signature, VerifyingKey},
    signature::Verifier,
};
use serde_json::{Value, json};
use ssh_key::{Algorithm, Certificate, HashAlg, PrivateKey, certificate::CertType};
use tokio::time::timeout;

const BOOT: &str = "bootstrap-marker";
const USER: &str = "leased-username";
const PASSWORD: &str = "leased-password";
const LEASE: &str = "database/creds/reader/lease-marker";
const APP: &str = "installation-marker";
const ACCESS: &str = "TemporaryAccessMarker";
const SECRET: &str = "temporary-secret-marker";
const SESSION: &str = "session-marker+/=";

fn database() -> Value {
    json!({"kind":"database", "issuer":"https://example.com", "role":"reader", "ttl_secs":120, "key":{"value_file":"issuer"}})
}

fn installation() -> Value {
    json!({"kind":"installation", "app_id":1, "installation_id":2, "repository_ids":[3], "permissions":{"contents":"read"}, "ttl_secs":3600, "key":{"value_file":"issuer"}})
}

fn cloud() -> Value {
    json!({"kind":"cloud", "issuer":"https://example.com", "region":"example-1", "service":"s3", "role":"arn:aws:iam::000000000000:role/reader", "actions":["s3:GetObject"], "resources":["arn:aws:s3:::example/item"], "ttl_secs":900, "key":{"value_file":"issuer"}})
}

fn config(mint: Value) -> Value {
    json!({"vaults":[{"name":"lab","services":[{
        "name":"up","host":"example.com","scheme":"https","permission":"always","scrub_patterns":false,
        "credential":{"mint":mint},"rules":[{"name":"blocked","path":"/blocked","action":"block"},
          {"name":"held","path":"/held","action":"approval"}]
    }]}]})
}

#[test]
fn bindings_are_exclusive_validated_and_fingerprinted_after_templates() {
    let parse = |v: Value| TrustConfig::parse(v.to_string().as_bytes());
    let mut valid = config(installation());
    valid["vaults"][0]["services"][0]["template"] = json!("github");
    let original = parse(valid.clone()).expect("template");
    let mut changed = valid.clone();
    changed["vaults"][0]["services"][0]["credential"]["mint"]["repository_ids"] = json!([4]);
    let changed = parse(changed).expect("changed");
    assert_ne!(
        original.vaults[0].services[0].basis,
        changed.vaults[0].services[0].basis
    );
    for field in [
        "value_file",
        "secret",
        "oauth",
        "header",
        "prefix",
        "placement",
    ] {
        let mut bad = valid.clone();
        bad["vaults"][0]["services"][0]["credential"][field] = json!("other");
        assert!(parse(bad).is_err());
    }
    valid["vaults"][0]["services"][0]["scheme"] = json!("http");
    assert!(parse(valid).is_err());
    for (mut mint, field, value) in [
        (installation(), "repository_ids", json!([])),
        (installation(), "permissions", json!({})),
        (installation(), "permissions", json!({"contents":"admin"})),
        (installation(), "ttl_secs", json!(60)),
        (cloud(), "actions", json!(["s3:*"])),
        (cloud(), "role", json!("*")),
        (cloud(), "ttl_secs", json!(899)),
        (cloud(), "resources", json!(["arn:aws:s3:::example/*"])),
        (cloud(), "issuer", json!("https://example.com/path")),
        (database(), "issuer", json!("https://example.com?query")),
        (database(), "issuer", json!("http://example.com")),
        (database(), "role", json!("../other")),
        (database(), "ttl_secs", json!(0)),
        (database(), "key", json!({"mint":installation()})),
        (database(), "key", json!({"value_file":"metrics_token"})),
        (
            database(),
            "key",
            json!({"secret":"TOKEN","value_file":"issuer"}),
        ),
        (database(), "key", json!(BOOT)),
        (database(), "key", json!({BOOT:"inline"})),
    ] {
        mint[field] = value;
        let error = parse(config(mint)).expect_err("invalid binding");
        assert!(!error.contains(BOOT));
    }
    let mut bad = config(database());
    bad["vaults"][0]["services"].as_array_mut().expect("services").push(json!({"name":"other","host":"other.example.com","scheme":"https","permission":"always","credential":{"value_file":"issuer","header":"authorization"}}));
    assert!(parse(bad).is_err());
}

struct Fixture {
    run: Running,
    remote: TcpListener,
    config: Value,
    store: Arc<FakeStore>,
}

impl Fixture {
    async fn new(mut mint: Value, key: &str) -> Self {
        let remote = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("remote");
        let addr = remote.local_addr().expect("address");
        if mint.get("issuer").is_some() {
            mint["issuer"] = json!(format!("http://{addr}"));
        }
        let mut config = config(mint);
        let service = &mut config["vaults"][0]["services"][0];
        service["host"] = json!(addr.to_string());
        service["scheme"] = json!("http");
        let state = temp_dir("issuer-state");
        let creds = temp_dir("issuer-creds");
        write_secret(&creds, "issuer", key);
        let store = Arc::new(FakeStore {
            values: HashMap::from([("BOOTSTRAP".into(), key.to_string())]),
            calls: Default::default(),
            pause: Default::default(),
        });
        let push = Arc::new(Recorder::default());
        let mut opts = OpenOpts::new("https://example.com", "proxy");
        opts.notifier = Some(push.clone());
        opts.approval_wait = Duration::from_secs(1);
        opts.config_path = Some(state.join("trust.json"));
        opts.secret_store = Some(store.clone());
        let trust = TrustConfig::parse(config.to_string().as_bytes()).expect("trust");
        let console = Console::open(trust, &state, &creds, opts).expect("console");
        let id = console
            .create_session("agent", "a@example.com", "lab", &["up".into()], 2)
            .expect("session");
        let token = console.take_reveal(&id, "a@example.com").expect("token");
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("proxy");
        let proxy = listener.local_addr().expect("proxy address");
        tokio::spawn(serve(console.clone(), listener));
        let run = Running {
            console,
            push,
            proxy,
            hits: Default::default(),
            seen: Default::default(),
            token,
            port: addr.port(),
            creds,
            state,
            id,
        };
        Self {
            run,
            remote,
            config,
            store,
        }
    }

    async fn request(&self, via: Via, method: &str, target: &str) -> String {
        match via {
            Via::Proxy => call(&self.run, method, target, "").await,
            Via::Reverse => self.reverse(method, target).await,
        }
    }

    async fn reverse(&self, method: &str, target: &str) -> String {
        let request = format!(
            "{method} /r/{}{target} HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            self.remote.local_addr().expect("address"),
            self.run.token
        );
        raw(self.run.proxy, &request).await
    }

    async fn receive(&self, line: &str) -> (TcpStream, String) {
        let (mut socket, _) = timeout(Duration::from_secs(4), self.remote.accept())
            .await
            .expect("missing request")
            .expect("connect");
        let mut bytes = read_headers(&mut socket).await.ok().expect("headers");
        let end = header_end(&bytes).expect("header length");
        let size = header_of(
            std::str::from_utf8(&bytes).expect("ascii"),
            "content-length",
        )
        .map(|n| n.parse::<usize>().expect("length"))
        .unwrap_or_default();
        let offset = bytes.len();
        bytes.resize(end + size, 0);
        socket.read_exact(&mut bytes[offset..]).await.expect("body");
        let request = String::from_utf8(bytes).expect("utf8");
        assert!(request.starts_with(&format!("{line} HTTP/1.1\r\n")));
        assert!(!request.contains(&self.run.token));
        (socket, request)
    }

    async fn clean(&self, responses: &[&str], markers: &[&str]) {
        let run = &self.run;
        let mut shown = responses.join("\n");
        shown.push_str(&std::fs::read_to_string(run.state.join("audit.log")).expect("audit"));
        shown
            .push_str(&std::fs::read_to_string(run.state.join("sessions.json")).expect("sessions"));
        shown.push_str(&run.console.render_metrics(0));
        shown.push_str(&format!("{:?}", run.console.config()));
        shown.push_str(&admin_page(&run.console, "/").await);
        for approval in run.console.approvals() {
            shown.push_str(&admin_page(&run.console, &format!("/approvals/{}", approval.id)).await);
        }
        for push in run.push.take() {
            shown.push_str(&push.body);
            shown.push_str(&push.title);
        }
        for marker in markers {
            assert!(!shown.contains(marker), "credential escaped");
        }
        assert!(
            timeout(Duration::from_millis(25), self.remote.accept())
                .await
                .is_err(),
            "unexpected call"
        );
    }
}

async fn reply(mut socket: TcpStream, code: u16, text: &str, extra: &str) {
    let response = format!(
        "HTTP/1.1 {code} Result\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{text}",
        text.len()
    );
    socket
        .write_all(response.as_bytes())
        .await
        .expect("response");
}

fn lease(ttl: u64) -> String {
    json!({"lease_id":LEASE, "lease_duration":ttl, "data":{"username":USER,"password":PASSWORD}})
        .to_string()
}

async fn revoke(f: &Fixture) {
    let (socket, request) = f.receive("PUT /v1/sys/leases/revoke").await;
    assert!(body(&request).contains(LEASE));
    assert_eq!(header_of(&request, "x-vault-token").as_deref(), Some(BOOT));
    reply(socket, 204, "", "").await;
}

#[tokio::test]
async fn only_approved_calls_fetch_a_key_and_use_a_lease_then_revoke() {
    let mut mint = database();
    mint["key"] = json!({"secret":"BOOTSTRAP"});
    let f = Fixture::new(mint, BOOT).await;
    let run = &f.run;
    assert!(run.console.config().uses_secret_store());
    let summary = crate::console::policy_cases::summarize(&run.console.config());
    assert_eq!(summary.secrets, ["BOOTSTRAP"]);
    let check = json!({"method":"GET","url":format!("http://{}/item", f.remote.local_addr().expect("address"))});
    assert!(
        route(
            run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &check.to_string()
        )
        .await
        .starts_with("HTTP/1.1 200")
    );
    assert!(
        call(run, "GET", "/blocked", "")
            .await
            .starts_with("HTTP/1.1 403")
    );
    let timed_out = call(run, "GET", "/held", "").await;
    assert_eq!(decision(&timed_out).as_deref(), Some("approval_timeout"));
    let encoded = STANDARD.encode(format!("{USER}:{PASSWORD}"));
    for allow in [false, true] {
        let serve = async {
            let approval = waiting_approval(&run.console).await;
            assert!(f.store.calls.lock().expect("store").is_empty());
            run.console
                .decide_approval(&approval.id, "a@example.com", allow)
                .expect("decision");
            if !allow {
                return;
            }
            let (socket, request) = f.receive("GET /v1/database/creds/reader").await;
            assert_eq!(header_of(&request, "x-vault-token").as_deref(), Some(BOOT));
            reply(socket, 200, &lease(120), "").await;
            let (socket, request) = f.receive("GET /held").await;
            assert!(!request.contains(BOOT) && !request.contains("spoof"));
            assert_eq!(
                header_of(&request, "authorization"),
                Some(format!("Basic {encoded}"))
            );
            reply(
                socket,
                200,
                &format!("{encoded} {USER} {PASSWORD} {LEASE}"),
                &format!("x-echo: {USER} {PASSWORD} {encoded}\r\n"),
            )
            .await;
            revoke(&f).await;
        };
        let (result, ()) =
            tokio::join!(call(run, "GET", "/held", "Authorization: spoof\r\n"), serve);
        if allow {
            assert!(result.contains("[redacted]"));
        } else {
            assert!(result.starts_with("HTTP/1.1 403"));
        }
        f.clean(
            &[&result, &timed_out],
            &[BOOT, USER, PASSWORD, LEASE, &encoded],
        )
        .await;
    }
    assert_eq!(f.store.calls.lock().expect("store").len(), 1);
}

#[tokio::test]
async fn approval_cannot_move_to_a_different_issuer_binding() {
    let mut mint = database();
    mint["key"] = json!({"secret":"BOOTSTRAP"});
    let f = Fixture::new(mint, BOOT).await;
    let edit = async {
        let approval = waiting_approval(&f.run.console).await;
        let mut changed = f.config.clone();
        changed["vaults"][0]["services"][0]["credential"]["mint"]["role"] = json!("other");
        std::fs::write(f.run.state.join("trust.json"), changed.to_string()).expect("config");
        f.run.console.reload("test").expect("reload");
        f.run
            .console
            .decide_approval(&approval.id, "a@example.com", true)
            .expect("decision");
    };
    let (result, ()) = tokio::join!(f.reverse("GET", "/held"), edit);
    assert!(result.starts_with("HTTP/1.1 403"));
    assert!(f.store.calls.lock().expect("store").is_empty());
    f.clean(&[&result], &[BOOT]).await;
}

#[tokio::test]
async fn lease_is_discarded_on_reload_or_revocation_during_issuance() {
    for via in [Via::Proxy, Via::Reverse] {
        for reload in [false, true] {
            let f = Fixture::new(database(), BOOT).await;
            let edit = async {
                let (socket, _) = f.receive("GET /v1/database/creds/reader").await;
                if reload {
                    let mut changed = f.config.clone();
                    changed["vaults"][0]["services"][0]["credential"]["mint"]["role"] =
                        json!("other");
                    std::fs::write(f.run.state.join("trust.json"), changed.to_string())
                        .expect("config");
                    f.run.console.reload("test").expect("reload");
                } else {
                    f.run
                        .console
                        .stop_session(&f.run.id, "operator")
                        .expect("end");
                }
                reply(socket, 200, &lease(90), "").await;
                revoke(&f).await;
            };
            let (result, ()) = tokio::join!(f.request(via, "GET", "/item"), edit);
            assert!(result.starts_with("HTTP/1.1 403"));
            assert_eq!(decision(&result).as_deref(), Some("denied"));
            f.clean(&[&result], &[BOOT, USER, PASSWORD, LEASE]).await;
        }
    }
}

#[tokio::test]
async fn issuer_refusals_are_fixed_errors_and_never_fall_back_or_follow_redirects() {
    let f = Fixture::new(database(), BOOT).await;
    for (code, text, cleanup) in [
        (200, lease(121), true),
        (200, lease(0), true),
        (200, BOOT.into(), false),
        (302, BOOT.into(), false),
        (500, PASSWORD.into(), false),
        (200, BOOT.repeat(10000), false),
    ] {
        let serve = async {
            let (socket, _) = f.receive("GET /v1/database/creds/reader").await;
            reply(socket, code, &text, "Location: /redirect\r\n").await;
            if cleanup {
                revoke(&f).await;
            }
        };
        let (result, ()) = tokio::join!(f.reverse("GET", "/item"), serve);
        assert_eq!(decision(&result).as_deref(), Some("credential_unavailable"));
        f.clean(&[&result], &[BOOT, USER, PASSWORD, LEASE]).await;
    }
    let audit = std::fs::read_to_string(f.run.state.join("audit.log")).expect("audit");
    assert!(audit.contains("credential issuance failed"));
}

fn grant(token: &str) -> Value {
    json!({"token":token,"expires_at":rfc3339(unix_now()+3601),"repository_selection":"selected", "repositories":[{"id":3}], "permissions":{"contents":"read","metadata":"read"}})
}

#[tokio::test]
async fn concurrent_installation_calls_sign_locally_and_get_distinct_scoped_tokens() {
    // Use a different implementation for fixture generation and verification.
    let rsa = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("rsa");
    let key = STANDARD.encode(rsa.to_pkcs1_der().expect("DER").as_bytes());
    let verify = VerifyingKey::<sha2::Sha256>::new(rsa.to_public_key());
    let f = Fixture::new(installation(), &key).await;
    let provider = async {
        let mut requests = vec![];
        let mut assertions = vec![];
        // Both requests must be in flight before either response is sent.
        for _ in 0..2 {
            let (socket, request) = f.receive("POST /app/installations/2/access_tokens").await;
            assert_eq!(
                serde_json::from_str::<Value>(body(&request)).expect("scope"),
                json!({"repository_ids":[3],"permissions":{"contents":"read"}})
            );
            let auth = header_of(&request, "authorization").expect("auth");
            let jwt = auth.strip_prefix("Bearer ").expect("bearer");
            let (signed, signature) = jwt.rsplit_once('.').expect("signature");
            let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64");
            let signature = Signature::try_from(signature.as_slice()).expect("signature");
            verify.verify(signed.as_bytes(), &signature).expect("RS256");
            let claims: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(signed.split_once('.').expect("claims").1)
                    .expect("claims"),
            )
            .expect("json");
            assert_eq!(claims["iss"], 1);
            assert!(claims["exp"].as_u64().expect("expiry") <= unix_now() + 300);
            assertions.push(jwt.to_string());
            requests.push(socket);
        }
        for (i, socket) in requests.into_iter().enumerate() {
            reply(socket, 201, &grant(&format!("{APP}-{i}")).to_string(), "").await;
        }
        let mut tokens = vec![];
        for _ in 0..2 {
            let (socket, request) = f.receive("GET /item").await;
            let auth = header_of(&request, "authorization").expect("installed token");
            assert!(!request.contains(&key) && !request.contains("spoof"));
            reply(socket, 200, &auth, &format!("x-echo: {auth}\r\n")).await;
            tokens.push(auth);
        }
        tokens.sort();
        assert_eq!(
            tokens,
            [format!("Bearer {APP}-0"), format!("Bearer {APP}-1")]
        );
        assertions
    };
    let (a, b, jwt) = tokio::join!(
        call(&f.run, "GET", "/item", "Authorization: spoof\r\n"),
        f.reverse("GET", "/item"),
        provider
    );
    assert!(a.contains("[redacted]") && b.contains("[redacted]"));
    f.clean(&[&a, &b], &[&key, APP, &jwt[0], &jwt[1]]).await;
    for (field, value) in [
        ("permissions", json!({"contents":"write"})),
        ("repositories", json!([{"id":3},{"id":4}])),
        ("repository_selection", json!("all")),
        ("expires_at", json!(rfc3339(unix_now() - 1))),
        ("expires_at", json!(rfc3339(unix_now() + 5000))),
    ] {
        let mut invalid = grant(APP);
        invalid[field] = value;
        let serve = async {
            let (socket, _) = f.receive("POST /app/installations/2/access_tokens").await;
            reply(socket, 201, &invalid.to_string(), "").await;
        };
        let (result, ()) = tokio::join!(f.reverse("GET", "/item"), serve);
        assert_eq!(decision(&result).as_deref(), Some("credential_unavailable"));
        f.clean(&[&result], &[APP, &key]).await;
    }
}

// Verify wire signatures independently of the production SigV4 library.
fn verify_signed(request: &str, secret: &str, id: &str, service: &str) -> String {
    use sha2::{Digest, Sha256};
    let hmac = |key: &[u8], text: &str| {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
        ring::hmac::sign(&key, text.as_bytes()).as_ref().to_vec()
    };
    let date = header_of(request, "x-amz-date").expect("date");
    let day = &date[..8];
    let auth = header_of(request, "authorization").expect("signed");
    let scope = format!("{day}/example-1/{service}/aws4_request");
    let rest = auth
        .strip_prefix(&format!(
            "AWS4-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders="
        ))
        .expect("scope");
    let (names, signature) = rest.split_once(", Signature=").expect("signature");
    let headers: String = names
        .split(';')
        .map(|n| format!("{n}:{}\n", header_of(request, n).expect("signed header")))
        .collect();
    let mut parts = request.split(' ');
    let method = parts.next().expect("method");
    let path = parts.next().expect("path");
    let hash = |text: &str| hex::encode(Sha256::digest(text));
    let canonical = format!(
        "{method}\n{path}\n\n{headers}\n{names}\n{}",
        hash(body(request))
    );
    let mut key = format!("AWS4{secret}").into_bytes();
    for label in [day, "example-1", service, "aws4_request"] {
        key = hmac(&key, label);
    }
    let expected = hmac(
        &key,
        &format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", hash(&canonical)),
    );
    assert_eq!(hex::encode(expected), signature);
    signature.into()
}

#[tokio::test]
async fn cloud_signs_the_exact_exchange_and_final_request_and_scrubs_every_component() {
    let id = "BootstrapAccessMarker";
    let mut binding = cloud();
    binding["key"] = json!({"secret":"BOOTSTRAP"});
    let f = Fixture::new(binding, &format!("{id}:{BOOT}")).await;
    for (path, header) in [
        ("/item?%58-AmZ-Signature=spoof", ""),
        ("/item?a=1&X%2dAmZ%2dCredential=spoof", ""),
        ("/item", "Date: spoof\r\n"),
        ("/item", "X-Amz-Security-Token: spoof\r\n"),
        ("/item", "X-Amz-Date: spoof\r\n"),
        ("/item", "X-Amz-Content-Sha256: spoof\r\n"),
        ("/item", "X-Amz-Copy-Source: spoof\r\n"),
        ("/item", "X-Amz-Acl: spoof\r\n"),
        ("/item", "X-Amz-Server-Side-Encryption: spoof\r\n"),
    ] {
        let result = call(&f.run, "PUT", path, header).await;
        assert!(result.starts_with("HTTP/1.1 400"));
        assert_eq!(decision(&result).as_deref(), Some("bad_request"));
        assert!(body(&result).contains("unsupported cloud signing inputs"));
    }
    assert!(f.store.calls.lock().expect("store").is_empty());
    f.clean(&[], &[id, BOOT]).await;
    let response = |arn: &str, expiration: u64| {
        format!(
            "<AssumeRoleResponse><AssumeRoleResult><AssumedRoleUser><Arn>{arn}</Arn></AssumedRoleUser><Credentials><AccessKeyId>{ACCESS}</AccessKeyId><SecretAccessKey>{SECRET}</SecretAccessKey><SessionToken>{SESSION}</SessionToken><Expiration>{}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>",
            rfc3339(expiration)
        )
    };
    for (role, ttl) in [("other", 890), ("reader", 0), ("reader", 1800)] {
        let bad = async {
            let (socket, exchange) = f.receive("POST /").await;
            let form: HashMap<String, String> =
                serde_urlencoded::from_str(body(&exchange)).expect("form");
            let arn = format!(
                "arn:aws:sts::000000000000:assumed-role/{role}/{}",
                form["RoleSessionName"]
            );
            reply(socket, 200, &response(&arn, unix_now() + ttl), "").await;
        };
        let (result, ()) = tokio::join!(f.reverse("GET", "/item"), bad);
        assert_eq!(decision(&result).as_deref(), Some("credential_unavailable"));
        f.clean(&[&result], &[id, BOOT, ACCESS, SECRET, SESSION])
            .await;
    }
    let serve = async {
        let (socket, exchange) = f.receive("POST /").await;
        assert!(!exchange.contains(BOOT));
        verify_signed(&exchange, BOOT, id, "sts");
        let form: HashMap<String, String> =
            serde_urlencoded::from_str(body(&exchange)).expect("form");
        assert_eq!(form["Action"], "AssumeRole");
        assert_eq!(form["RoleArn"], cloud()["role"]);
        assert_eq!(form["DurationSeconds"], "900");
        let policy: Value = serde_json::from_str(&form["Policy"]).expect("policy");
        assert_eq!(
            policy["Statement"],
            json!([{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::example/item"]}])
        );
        let arn = format!(
            "arn:aws:sts::000000000000:assumed-role/reader/{}",
            form["RoleSessionName"]
        );
        reply(socket, 200, &response(&arn, unix_now() + 901), "").await;
        let (socket, request) = f.receive("GET /item").await;
        assert!(
            !request.contains(SECRET)
                && !request.contains(BOOT)
                && !request.contains(id)
                && !request.contains("spoof")
        );
        assert_eq!(
            header_of(&request, "x-amz-security-token").as_deref(),
            Some(SESSION)
        );
        let signature = verify_signed(&request, SECRET, ACCESS, "s3");
        let echo = format!(
            "{SECRET} {SESSION} {} {}",
            header_of(&request, "authorization").expect("auth"),
            STANDARD.encode(SESSION)
        );
        reply(socket, 200, &echo, &format!("x-echo: {echo}\r\n")).await;
        signature
    };
    let (result, signature) = tokio::join!(
        call(&f.run, "GET", "/item", "Authorization: spoof\r\n"),
        serve
    );
    assert!(result.contains("[redacted]"));
    f.clean(
        &[&result],
        &[
            id,
            BOOT,
            ACCESS,
            SECRET,
            SESSION,
            &signature,
            &STANDARD.encode(SESSION),
        ],
    )
    .await;
}

fn certificate() -> (PrivateKey, PrivateKey, String, Value) {
    let generate = || PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Ed25519).expect("key");
    let ca = generate();
    let key = STANDARD.encode(ca.to_bytes().expect("private"));
    let subject = generate();
    let mint = json!({"kind":"certificate","public_key":subject.public_key().to_openssh().expect("subject"), "principals":["reader"],"ttl_secs":60,"key":{"value_file":"issuer"}});
    (ca, subject, key, mint)
}

#[tokio::test]
async fn certificate_is_local_policy_gated_and_bound_to_subject_principals_and_expiry() {
    let (ca, subject, key, mint) = certificate();
    let f = Fixture::new(mint.clone(), &key).await;
    for (field, value) in [
        ("principals", json!([])),
        ("principals", json!(["*"])),
        ("public_key", json!(key)),
        ("ttl_secs", json!(3601)),
    ] {
        let mut invalid = mint.clone();
        invalid[field] = value;
        assert!(TrustConfig::parse(config(invalid).to_string().as_bytes()).is_err());
    }
    assert!(
        f.reverse("GET", "/certificate")
            .await
            .starts_with("HTTP/1.1 403")
    );
    assert!(
        f.reverse("POST", "/other")
            .await
            .starts_with("HTTP/1.1 403")
    );
    assert!(
        f.reverse("POST", "/certificate?principal=other")
            .await
            .starts_with("HTTP/1.1 400")
    );
    f.run
        .console
        .grant(
            &f.run.id,
            "operator",
            "up",
            None,
            crate::permission::Permission::Approval,
        )
        .expect("hold");
    for via in [Via::Reverse, Via::Proxy] {
        let approve = async {
            let approval = waiting_approval(&f.run.console).await;
            f.run
                .console
                .decide_approval(&approval.id, "a@example.com", true)
                .expect("approve");
        };
        let start = unix_now();
        let (result, ()) = tokio::join!(f.request(via, "POST", "/certificate"), approve);
        let received = unix_now();
        let cert = Certificate::from_openssh(body(&result)).expect("public certificate");
        let trusted = [ca.fingerprint(HashAlg::Sha256)];
        assert!((start..=received).contains(&cert.valid_after()));
        assert!((start + 60..=received + 60).contains(&cert.valid_before()));
        cert.validate_at(received, &trusted)
            .expect("signature and validity");
        assert!(cert.validate_at(cert.valid_after() - 1, &trusted).is_err());
        assert!(cert.validate_at(cert.valid_before(), &trusted).is_err());
        assert_eq!(cert.public_key(), subject.public_key().key_data());
        assert_eq!(cert.cert_type(), CertType::User);
        assert_eq!(cert.valid_principals(), ["reader"]);
        assert_eq!(cert.valid_before() - cert.valid_after(), 60);
        assert!(cert.extensions().is_empty());
        assert_eq!(
            header_of(&result, "cache-control").as_deref(),
            Some("no-store")
        );
        f.clean(&[&result], &[&key, "PRIVATE KEY"]).await;
    }
}

#[tokio::test]
async fn certificate_key_fetch_cannot_outlive_authorization() {
    let (_, _, key, mut mint) = certificate();
    mint["key"] = json!({"secret":"BOOTSTRAP"});
    for via in [Via::Proxy, Via::Reverse] {
        for reload in [false, true] {
            let f = Fixture::new(mint.clone(), &key).await;
            let (started, fetching) = tokio::sync::oneshot::channel();
            let (resume, paused) = tokio::sync::oneshot::channel();
            *f.store.pause.lock().expect("pause") = Some(FetchPause {
                started,
                resume: paused,
            });
            let change = async {
                timeout(Duration::from_secs(4), fetching)
                    .await
                    .expect("fetch timeout")
                    .expect("fetch started");
                if reload {
                    let mut changed = f.config.clone();
                    changed["vaults"][0]["services"][0]["credential"]["mint"]["principals"] =
                        json!(["other"]);
                    std::fs::write(f.run.state.join("trust.json"), changed.to_string())
                        .expect("config");
                    f.run.console.reload("test").expect("reload");
                } else {
                    f.run
                        .console
                        .stop_session(&f.run.id, "operator")
                        .expect("end");
                }
                resume.send(()).expect("release fetch");
            };
            let (result, ()) = tokio::join!(f.request(via, "POST", "/certificate"), change);
            assert!(result.starts_with("HTTP/1.1 403"));
            assert_eq!(decision(&result).as_deref(), Some("denied"));
            assert!(!result.contains("ssh-ed25519-cert"));
            f.clean(&[&result], &[&key, "PRIVATE KEY"]).await;
        }
    }
}

#[test]
fn issuer_process_logs_do_not_contain_credentials() {
    // Run the wire cases with real stdout/stderr instead of relying on the
    // test harness's per-thread capture (the proxy runs on worker tasks).
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "console::proxy::tests::issuer::",
            "--skip",
            "issuer_process_logs",
            "--nocapture",
        ])
        .output()
        .expect("run wire tests");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("concurrent_installation_calls"));
    assert!(stderr.contains("trust config reloaded"));
    for marker in [
        BOOT,
        USER,
        PASSWORD,
        LEASE,
        APP,
        ACCESS,
        SECRET,
        SESSION,
        "BootstrapAccessMarker",
        "eyJhbGciOiJSUzI1Ni",
        "b3BlbnNzaC1rZXktdjE",
        "PRIVATE KEY",
        &STANDARD.encode(format!("{USER}:{PASSWORD}")),
    ] {
        assert!(
            !stdout.contains(marker) && !stderr.contains(marker),
            "credential in logs"
        );
    }
}
