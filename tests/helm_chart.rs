//! `deploy/helm/boopie`, rendered with `helm template`.
//!
//! Skipped, with a note on stderr, when `helm` is not installed (`HELM`
//! names another binary), so `cargo test` still needs only Rust.

use std::path::PathBuf;
use std::process::Command;

fn chart() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("deploy/helm/boopie")
}

fn helm() -> Option<String> {
    let bin = std::env::var("HELM").unwrap_or_else(|_| "helm".into());
    let ok = Command::new(&bin)
        .arg("version")
        .output()
        .is_ok_and(|out| out.status.success());
    if ok {
        Some(bin)
    } else {
        eprintln!("helm is not installed; skipping");
        None
    }
}

/// `helm template` with the CI values and `--set` overrides.
fn render(helm: &str, sets: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(helm);
    cmd.arg("template")
        .arg("t")
        .arg(chart())
        .arg("-f")
        .arg(chart().join("ci/test-values.yaml"));
    for set in sets {
        cmd.arg("--set").arg(set);
    }
    let out = cmd.output().expect("run helm");
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// The rendered documents, each with its `kind`.
fn documents(text: &str) -> Vec<(String, String)> {
    text.split("\n---")
        .filter_map(|doc| {
            let kind = doc
                .lines()
                .find_map(|line| line.strip_prefix("kind: "))?
                .trim()
                .to_string();
            Some((kind, doc.to_string()))
        })
        .collect()
}

fn count(doc: &str, needle: &str) -> usize {
    doc.matches(needle).count()
}

#[test]
fn renders_no_secret_and_locks_down_every_pod() {
    let Some(helm) = helm() else { return };
    let text = render(&helm, &[]).expect("render");
    let docs = documents(&text);
    let kinds: Vec<&str> = docs.iter().map(|(kind, _)| kind.as_str()).collect();
    assert!(
        !kinds.contains(&"Secret"),
        "the chart rendered a Secret: {kinds:?}"
    );
    assert!(
        !text.contains("hostPath") && !text.contains("hostNetwork") && !text.contains("hostPID"),
        "a pod reaches into the node"
    );

    let deployments: Vec<&String> = docs
        .iter()
        .filter(|(kind, _)| kind == "Deployment")
        .map(|(_, doc)| doc)
        .collect();
    assert_eq!(deployments.len(), 2, "broker and console");
    for doc in deployments {
        assert!(doc.contains("replicas: 1"), "{doc}");
        assert!(doc.contains("automountServiceAccountToken: false"), "{doc}");
        assert!(doc.contains("runAsNonRoot: true"), "{doc}");
        assert!(doc.contains("type: RuntimeDefault"), "{doc}");
        // prepare, the component, and the login gate.
        assert_eq!(count(doc, "readOnlyRootFilesystem: true"), 3, "{doc}");
        assert_eq!(count(doc, "allowPrivilegeEscalation: false"), 3, "{doc}");
        assert_eq!(count(doc, "drop: [\"ALL\"]"), 3, "{doc}");
        // Credentials are copied into memory only.
        assert!(doc.contains("medium: Memory"), "{doc}");
        assert!(doc.contains("defaultMode: 0440"), "{doc}");
        assert!(!doc.contains("privileged: true"), "{doc}");
    }

    // Secrets are referenced by name only, never rendered or inlined.
    for name in [
        "boopie-broker-credentials",
        "boopie-console-credentials",
        "boopie-approver",
    ] {
        for line in text.lines().filter(|line| line.contains(name)) {
            let line = line.trim();
            assert!(
                line == format!("secretName: {name}") || line == format!("name: {name}"),
                "{name} appears outside a reference: {line}"
            );
        }
    }

    // The gate sets X-Approver-Email from the login, never a constant.
    assert!(text.contains("header_up X-Approver-Email {http.auth.user.id}"));
    assert!(text.contains("admin off"), "the gate's admin API is on");

    // The PVCs, which hold the audit log, survive an uninstall.
    for (_, doc) in docs
        .iter()
        .filter(|(kind, _)| kind == "PersistentVolumeClaim")
    {
        assert!(doc.contains("helm.sh/resource-policy: keep"), "{doc}");
    }

    // The ingress hosts come from the origins.
    assert!(text.contains("- host: \"aac.example.com\""), "{text}");
    assert!(text.contains("- host: \"boopie.example.com\""), "{text}");
    assert_eq!(
        count(&text, "image: ghcr.io/smangings/boopie@sha256:"),
        4,
        "both prepare and both application containers"
    );
    assert_eq!(count(&text, "image: caddy:2.11.9@sha256:"), 2);
    assert_eq!(count(&text, "  tls:"), 2);
    assert!(text.contains("secretName: aac-example-com-tls"));
    assert!(text.contains("secretName: boopie-example-com-tls"));
    for prefix in ["AAC_BROKER", "BOOPIE"] {
        assert!(text.contains(&format!("name: {prefix}_NTFY_URL")));
        assert!(text.contains(&format!("name: {prefix}_NTFY_TOPIC")));
    }
}

#[test]
fn unpinned_tags_and_external_tls_require_explicit_opt_in() {
    let Some(helm) = helm() else { return };
    let text = render(
        &helm,
        &[
            "image.digest=",
            "image.allowUnpinnedTag=true",
            "ingress.tlsTerminatedUpstream=true",
            "ingress.consoleTlsSecret=",
            "ingress.brokerTlsSecret=",
            "networkPolicy.proxyFrom=null",
        ],
    )
    .expect("opt in");
    let tag = format!(
        "image: ghcr.io/smangings/boopie:{}",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(count(&text, &tag), 4);
    assert_eq!(count(&text, "kind: Ingress"), 2);
    assert!(!text.contains("  tls:"));
    assert_eq!(count(&text, "kind: NetworkPolicy"), 2);
    for (_, doc) in documents(&text)
        .iter()
        .filter(|(kind, _)| kind == "NetworkPolicy")
    {
        assert!(doc.contains("port: http") && !doc.contains("port: proxy"));
    }
}

#[test]
fn a_network_policy_with_no_peers_lets_nothing_in() {
    let Some(helm) = helm() else { return };
    let text = render(
        &helm,
        &[
            "ingress.enabled=false",
            "networkPolicy.gateFrom=null",
            "networkPolicy.proxyFrom=null",
        ],
    )
    .expect("render");
    let policies: Vec<String> = documents(&text)
        .into_iter()
        .filter(|(kind, _)| kind == "NetworkPolicy")
        .map(|(_, doc)| doc)
        .collect();
    assert_eq!(policies.len(), 2);
    for doc in policies {
        assert!(doc.contains("ingress: []"), "{doc}");
    }
}

#[test]
fn missing_or_malformed_settings_stop_the_render() {
    let Some(helm) = helm() else { return };
    let default = Command::new(&helm)
        .arg("template")
        .arg("t")
        .arg(chart())
        .output()
        .expect("helm");
    assert!(
        !default.status.success(),
        "the defaults rendered without an origin"
    );
    assert!(String::from_utf8_lossy(&default.stderr).contains("broker.origin"));

    for (set, message) in [
        ("broker.origin=https://aac.example.com/", "broker.origin"),
        ("broker.origin=http://aac.example.com", "broker.origin"),
        ("broker.origin=https://AAC.example.com", "broker.origin"),
        (
            "console.origin=https://boopie.example.com/admin",
            "console.origin",
        ),
        ("broker.credentialsSecret=", "broker.credentialsSecret"),
        (
            "broker.notifier.url=http://127.0.0.1",
            "broker.notifier.url",
        ),
        ("broker.notifier.topic=bad topic", "broker.notifier.topic"),
        ("broker.relayUrl=ws://relay.example.com", "broker.relayUrl"),
        ("loginGate.envSecret=", "loginGate.envSecret"),
        ("console.trust=null", "console.trust"),
        ("console.existingTrustConfigMap=trust", "not both"),
        ("console.notifier.topic=", "console.notifier"),
        (
            "console.notifier.url=http://127.0.0.1",
            "console.notifier.url",
        ),
        ("image.digest=", "image.digest"),
        ("ingress.brokerTlsSecret=", "ingress.brokerTlsSecret"),
        ("ingress.consoleTlsSecret=", "ingress.consoleTlsSecret"),
        ("networkPolicy.gateFrom=null", "networkPolicy.gateFrom"),
        ("image.digest=sha256:abc", "image.digest"),
    ] {
        let err = render(&helm, &[set]).expect_err(set);
        assert!(err.contains(message), "{set}: {err}");
    }
}

#[test]
fn the_console_is_optional() {
    let Some(helm) = helm() else { return };
    let text = render(&helm, &["console.enabled=false"]).expect("render");
    assert!(!text.contains("boopie.example.com"));
    assert!(!text.contains("BOOPIE_SOCKET"));
    let deployments = documents(&text)
        .into_iter()
        .filter(|(kind, _)| kind == "Deployment")
        .count();
    assert_eq!(deployments, 1);
}

#[test]
fn the_chart_app_version_matches_the_package() {
    let chart = std::fs::read_to_string(chart().join("Chart.yaml")).expect("Chart.yaml");
    let app = chart
        .lines()
        .find_map(|line| line.strip_prefix("appVersion: "))
        .expect("appVersion");
    assert_eq!(
        app.trim().trim_matches('"'),
        env!("CARGO_PKG_VERSION"),
        "set appVersion in deploy/helm/boopie/Chart.yaml to the Cargo.toml version"
    );
}
