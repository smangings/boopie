use super::*;
use crate::console::{config::TrustConfig, policy_cases::run_cases};
use serde_json::json;

fn config(rule: Value) -> Value {
    let mut trust: Value =
        serde_json::from_slice(include_bytes!("../../../examples/trust.json")).expect("example");
    let service = &mut trust["vaults"][0]["services"][0];
    service["tools"] = json!([]);
    service["permission"] = json!("never");
    service["rules"] = json!([rule]);
    trust
}

#[test]
fn validate_predicates_without_echoing_input_and_keep_old_fingerprints() {
    let plain = json!({"name":"test", "path":"*", "action":"allow"});
    let parse = |rule| TrustConfig::parse(config(rule).to_string().as_bytes());
    let old = parse(plain.clone()).expect("plain");
    let service = &old.vaults[0].services[0];
    assert_eq!(
        serde_json::to_string(&service.rules[0]).expect("rule"),
        r#"{"name":"test","methods":[],"path":"*","action":"Allow"}"#
    );
    let mut rule = plain.clone();
    rule["json_equals"] = json!({"pointer":"/data/0/a~1b~0", "value":42});
    let first = parse(rule.clone()).expect("test");
    let basis = &first.vaults[0].services[0].basis;
    assert_ne!(basis, &service.basis);
    rule["graphql_operation"] = json!("_Read2");
    assert_ne!(
        basis,
        &parse(rule).expect("both").vaults[0].services[0].basis
    );
    for invalid in [
        Value::Null,
        json!(""),
        json!("0Bad"),
        json!("é"),
        json!("a".repeat(129)),
        json!(["private-marker"]),
    ] {
        let mut rule = plain.clone();
        rule["graphql_operation"] = invalid;
        assert!(
            !parse(rule)
                .expect_err("invalid name")
                .contains("private-marker")
        );
    }
    for invalid in [
        Value::Null,
        json!({}),
        json!({"pointer":"", "value":true}),
        json!({"pointer":"key", "value":true}),
        json!({"pointer":"/a~2", "value":true}),
        json!({"pointer":"/".repeat(33),"value":true}),
        json!({"pointer":format!("/{}", "a".repeat(256)),"value":true}),
        json!({"pointer":"/x", "value":true,"private-marker":1}),
        json!({"pointer":"/x", "value":null}),
        json!({"pointer":"/x", "value":[]}),
        json!({"pointer":"/x", "value":""}),
        json!({"pointer":"/x", "value":"a".repeat(1025)}),
        json!({"pointer":"/x", "value":1.5}),
        json!({"pointer":"/x", "value":1_u64<<53}),
    ] {
        let mut rule = plain.clone();
        rule["json_equals"] = invalid;
        assert!(
            !parse(rule)
                .expect_err("invalid test")
                .contains("private-marker")
        );
    }
}

#[test]
fn json_is_bounded_strict_and_typed() {
    let check = JsonEquals {
        pointer: "/data/0/a~1b~0".into(),
        value: json!(42),
    };
    for (v, expected) in [
        (json!(42), Some(true)),
        (json!(-42), Some(false)),
        (json!("42"), None),
        (json!(42.0), None),
        (json!(null), None),
    ] {
        assert_eq!(check.matches(&json!({"data":[{"a/b~":v}]})), expected);
    }
    for bad in [
        b"".as_slice(),
        b"\xff",
        b"{}{}",
        br#"{"action":"issues.create","Action":"repo.delete"}"#,
        br#"{"nested":{"Key":1,"key":2}}"#,
        br#"{"x":{"k":1,"\u006b":2}}"#,
        format!("{}0{}", "[".repeat(33), "]".repeat(33)).as_bytes(),
        format!("[{}0]", "0,".repeat(MAX_VALUES)).as_bytes(),
    ] {
        assert!(parse_json(bad).is_none());
    }
}

#[test]
fn graphql_checks_the_document_not_just_a_name() {
    let valid = json!({"query":"# mutation Fake { x }\nquery Read { ...F } fragment F on T { f(a:\"} mutation Fake {\") }", "operationName":"Read"});
    assert_eq!(operation(&valid, false).as_deref(), Some("Read"));
    assert!(operation(&valid, true).is_none());
    for bad in [
        json!([valid]),
        json!({"operationName":"Read"}),
        json!({"extensions":{"persistedQuery":{}}}),
        json!({"query":"mutation Write { f }", "operationName":"Read"}),
        json!({"query":"query Read { f }", "operationName":null}),
        json!({"query":"query Read { f }", "variables":[]}),
        json!({"query":"{ f }"}),
        json!({"query":"query Read {"}),
        json!({"query":"query Read { f } mutation Write { x }", "operationName":"Read"}),
        json!({"query":"query Read { f } type T { f: Int }"}),
        json!({"query":format!("query Read {{ {} }}", "f ".repeat(5000))}),
        json!({"query":format!("query Read {{ {}x{} }}", "f {".repeat(40), "}".repeat(40))}),
        json!({"query":format!("query Read {{ f }} #{}", "x".repeat(32768))}),
    ] {
        assert!(operation(&bad, false).is_none());
    }
}

#[test]
fn a_broad_allow_cannot_skip_inspection_or_a_global_block() {
    let mut trust = config(json!({"name":"open", "path":"*", "action":"allow"}));
    trust["rules"] = json!([{"name":"guard", "path":"/rpc", "action":"block",
        "json_equals":{"pointer":"/restricted", "value":true}}]);
    let cfg = TrustConfig::parse(trust.to_string().as_bytes()).expect("config");
    let vault = &cfg.vaults[0];
    let url = format!("http://{}/rpc", vault.services[0].host);
    let cases = json!({"session":{"vault":vault.name},"cases":[
        {"method":"POST","url":url,"body":"{}","expect":"deny","reason":"body_unavailable"},
        {"method":"POST","url":url,"body":"{","expect":"deny","reason":"body_unavailable"},
        {"method":"POST","url":url,"body":r#"{"restricted":true}"#,"expect":"deny","rule":"guard"},
        {"method":"POST","url":url,"body":r#"{"restricted":false}"#,"expect":"allow","rule":"open"}
    ]});
    let report = run_cases(&cfg, cases.to_string().as_bytes()).expect("cases");
    assert_eq!(report.failed, 0, "{report:?}");
}

#[test]
fn body_cases_pay_for_each_predicate_before_running() {
    let mut trust = config(json!({"name":"open", "path":"*", "action":"allow"}));
    trust["rules"] = Value::Array(
        (0..256)
            .map(|i| {
                json!({"name":format!("guard-{i}"),
        "path":"*", "action":"block", "json_equals":{"pointer":"/restricted", "value":true}})
            })
            .collect(),
    );
    let cfg = TrustConfig::parse(trust.to_string().as_bytes()).expect("config");
    let vault = &cfg.vaults[0];
    let case = json!({"method":"POST", "url":format!("http://{}/rpc",vault.services[0].host), "body":"{}", "expect":"deny"});
    let cases = json!({"session":{"vault":vault.name}, "cases":vec![case; 50]});
    let error = run_cases(&cfg, cases.to_string().as_bytes()).expect_err("over budget");
    assert!(error.contains("work units"));
}

#[test]
fn cases_share_scope_precedence_body_matching_and_seeded_counters() {
    let mut trust = config(json!({"name":"open", "path":"/rpc", "action":"allow",
        "graphql_operation":"Create", "json_equals":{"pointer":"/variables/public","value":true}}));
    trust["rules"] =
        json!([{"name":"stop", "path":"/rpc", "action":"block", "graphql_operation":"Remove"}]);
    trust["vaults"][0]["rules"] = json!([{"name":"cap", "path":"/rpc", "action":"rate_limit",
        "max_requests":1,"window_secs":60,"graphql_operation":"Create"}]);
    let cfg = TrustConfig::parse(trust.to_string().as_bytes()).expect("config");
    let vault = &cfg.vaults[0];
    let url = format!("http://{}/rpc", vault.services[0].host);
    let create = r#"{"query":"mutation Create { privateMarker }", "variables":{"public":true}}"#;
    let cases = json!({"session":{"vault":vault.name},"cases":[
        {"method":"POST","url":url,"expect":"deny","reason":"body_unavailable"},
        {"method":"POST","url":url,"body":create,"expect":"allow","rule":"open"},
        {"method":"POST","url":url,"body":create,"sent_before":1,"approved":true,"expect":"rate_limited","rule":"cap"},
        {"method":"POST","url":url,"body":create.replace("Create","Remove"),"approved":true,"expect":"deny","rule":"stop"},
        {"method":"POST","url":url,"body":create.replace("true","false"),"expect":"deny","reason":"service_permission"},
        {"method":"POST","url":url,"body":create.replace("true","1"),"expect":"deny","reason":"service_permission"},
        {"method":"POST","url":url,"body":create.replace("Create","Read"),"sent_before":1,"expect":"deny","reason":"service_permission"},
        {"method":"POST","url":url,"body":"privateMarker","expect":"deny","reason":"body_unavailable"},
        {"method":"POST","url":format!("{url}?query=x"),"body":create,"expect":"deny","reason":"body_unavailable"}
    ]});
    let report = run_cases(&cfg, cases.to_string().as_bytes()).expect("cases");
    assert_eq!(report.failed, 0, "{report:?}");
    assert!(
        !serde_json::to_string(&report)
            .expect("report")
            .contains("privateMarker")
    );
}
