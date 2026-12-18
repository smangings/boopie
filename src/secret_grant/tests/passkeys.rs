use super::*;
use crate::broker::tests::{EMAIL, ORIGIN, ask_query, fixture, fp};
use crate::passkey::tests::{body, csrf, install};
use base64::Engine;
use bytes::Bytes;
use http::{Request as HttpRequest, StatusCode};
use http_body_util::{BodyExt, Full};
use tower::ServiceExt;

fn mark(w: &mut World) {
    let service = Arc::get_mut(&mut w.svc).expect("only owner");
    service.identities[0].grants[0].step_up = true;
    service.passkeys = crate::passkey::Passkeys::open(&w.dir, ORIGIN).expect("keys");
}

#[test]
fn passkey_is_required_for_reads_mappings_and_every_bundle_containing_the_secret() {
    let mut w = world();
    let [mut phone] = install(&w.dir, ORIGIN, [EMAIL]);
    mark(&mut w);
    let f = fixture();
    f.broker.set_secret_service(w.svc.clone());
    f.broker.set_identity_names(["identity-a".into()]);
    w.svc.set_release_gate(f.broker.release_gate());
    let send = |path: &str, post: Option<&str>| {
        let req = HttpRequest::builder()
            .method(if post.is_some() { "POST" } else { "GET" })
            .uri(path)
            .header(crate::gate::APPROVER_HEADER, EMAIL)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::copy_from_slice(
                post.unwrap_or_default().as_bytes(),
            )))
            .expect("request");
        w.rt.block_on(async {
            let response = crate::web::router(f.broker.clone())
                .oneshot(req)
                .await
                .expect("response");
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("html")
                .to_bytes();
            (status, String::from_utf8(bytes.to_vec()).expect("text"))
        })
    };
    let queries = [
        read_query(&w.hash_a, "FOO", 1),
        release_query(
            &w.hash_a,
            Release::Bundle("fast".into()),
            CMD_B,
            &"02".repeat(16),
        ),
        release_query(
            &w.hash_a,
            Release::Secrets(vec![Mapping {
                env: "ALIAS".into(),
                secret: "FOO".into(),
            }]),
            CMD_B,
            &"03".repeat(16),
        ),
        release_query(
            &w.hash_a,
            Release::Bundle("deploy".into()),
            CMD_B,
            &"04".repeat(16),
        ),
    ];
    for (n, query) in queries.into_iter().enumerate() {
        let rx = ask_query(
            &f.broker,
            fp(1),
            "identity-a",
            query,
            &format!("release-{n}"),
        );
        let id = w.svc.list_pending().remove(0).id;
        let path = format!("/g/{id}");
        let action = format!("{path}/approve");
        let (_, html) = send(&path, None);
        assert!(html.contains("Verify and approve once"));
        assert_ne!(w.svc.approve(&id, EMAIL), Decision::Done);
        let (status, error) = send(
            &action,
            Some(&format!("csrf={}&assertion=invalid-marker", csrf(&html))),
        );
        assert!(status.is_client_error());
        assert!(w.source.calls.lock().expect("calls").is_empty());
        let (_, retry) = send(&path, None);
        let assertion = phone.sign(&retry);
        let signature =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&assertion.response.signature);
        let vote = body(csrf(&retry), &assertion);
        assert_eq!(send(&action, Some(&vote)).0, StatusCode::SEE_OTHER);
        assert_eq!(send(&action, Some(&vote)).0, StatusCode::FORBIDDEN);
        assert!(rx.blocking_recv().expect("reply").approved);
        assert!(!w.source.calls.lock().expect("calls").is_empty());
        w.source.calls.lock().expect("calls").clear();
        let audit = std::fs::read_to_string(w.dir.join("audit.log")).expect("audit");
        let broker_log = std::fs::read_to_string(f.dir.join("audit.log")).expect("audit");
        let pushes = w.push.take();
        assert_eq!(pushes[0].body, w.svc.page_url(&id));
        let shown = format!("{audit}{broker_log}{pushes:?}{html}{retry}{error}");
        for marker in [
            "value-foo",
            "value-bar",
            "invalid-marker",
            &signature,
            &w.hash_a,
            &f.secret,
        ] {
            assert!(!shown.contains(marker));
        }
    }
}

#[test]
fn passkey_vote_cannot_outlive_the_waiter_or_skip_audit_or_quorum() {
    for reason in [
        "expiry",
        "audit",
        "edit",
        "deny",
        "disconnect",
        "ok",
        "mixed",
    ] {
        let mut w = world_with_quorum(true);
        let [mut first, mut second] = install(&w.dir, ORIGIN, ["first", "second"]);
        mark(&mut w);
        let (submit, rx) = if reason == "mixed" {
            let grants = &mut Arc::get_mut(&mut w.svc).expect("only owner").identities[0].grants;
            grants[0].step_up = false;
            grants[1].step_up = true;
            ask_release(
                &w,
                Release::Bundle("deploy".into()),
                CMD_A,
                &"06".repeat(16),
            )
        } else {
            ask(
                &w,
                "identity-a",
                &w.hash_a,
                &["FOO"],
                CMD_A,
                &"06".repeat(16),
            )
        };
        let Submit::Pending(id) = submit else {
            panic!("not held")
        };
        let form = |by| w.svc.passkey_form(&id, by, by).expect("options");
        let vote = |by: &str, proof: &str| {
            w.svc.approve_with(
                &id,
                by,
                crate::passkey::Answer {
                    csrf: by,
                    assertion: proof,
                },
            )
        };
        let proof = serde_json::to_string(&first.sign(&form("first"))).expect("assertion");
        assert_eq!(vote("first", &proof), Decision::Done);
        assert_ne!(vote("first", &proof), Decision::Done);
        assert_ne!(w.svc.approve(&id, "second"), Decision::Done);
        assert!(w.source.calls.lock().expect("calls").is_empty());
        let proof = serde_json::to_string(&second.sign(&form("second"))).expect("assertion");
        match reason {
            "expiry" => w.svc.set_now(1_700_000_000 + EXPIRY_SECS),
            "audit" => w.svc.audit.fail_next_append(5),
            "edit" => {
                let mut grant = w.svc.read_grant(&id).expect("grant");
                grant.names[0] = "BAR".into();
                w.svc.write_grant(&grant).expect("edit");
            }
            "deny" => assert_eq!(w.svc.deny(&id, "first"), Decision::Done),
            "disconnect" => {
                drop(rx);
                assert_ne!(vote("second", &proof), Decision::Done);
                assert!(w.source.calls.lock().expect("calls").is_empty());
                continue;
            }
            _ => (),
        }
        let approved = matches!(reason, "ok" | "mixed");
        assert_eq!(vote("second", &proof) == Decision::Done, approved);
        assert_eq!(rx.blocking_recv().expect("reply").approved, approved);
        assert_eq!(
            w.source.calls.lock().expect("calls").len(),
            usize::from(approved) + usize::from(reason == "mixed")
        );
    }
}
