//! Built-in service templates.
//!
//! A service that names a `template` takes the template's host, scheme,
//! credential placement, and tools for each of those it does not set
//! itself. A template never says where the value comes from: the trust
//! config always names the file or the secret, and the permission.
//!
//! Each template is a JSON file in `templates/`, shaped like a service in
//! the trust config without `name`, `permission`, `rules`, or a credential
//! source. A template for a self-hosted API has no `host`.

use serde::Deserialize;

use super::{RawCredential, RawService, RawTool};

/// Every built-in template, by name, in handbook order.
const TEMPLATES: &[(&str, &str)] = &[
    ("anthropic", include_str!("templates/anthropic.json")),
    ("github", include_str!("templates/github.json")),
    ("gitlab", include_str!("templates/gitlab.json")),
    (
        "home-assistant",
        include_str!("templates/home-assistant.json"),
    ),
    ("openai", include_str!("templates/openai.json")),
    ("proxmox", include_str!("templates/proxmox.json")),
    ("telegram", include_str!("templates/telegram.json")),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    #[serde(default)]
    host: Option<String>,
    scheme: String,
    credential: RawCredential,
    tools: Vec<RawTool>,
}

/// The names of the built-in templates, for an error message.
fn names() -> String {
    TEMPLATES
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Fill in what `service` leaves out from the template it names. A field
/// the service sets wins. The credential's placement is taken whole: when
/// the service sets any placement field, none comes from the template.
/// Neither the credential source nor the permission ever comes from one.
pub(super) fn apply(service: &mut RawService, label: &str) -> Result<(), String> {
    let Some(name) = service.template.as_deref() else {
        return Ok(());
    };
    // The name is not echoed: a misplaced value in this field stays out of
    // the error, and so out of the journal.
    let Some((_, json)) = TEMPLATES.iter().find(|(known, _)| *known == name) else {
        return Err(format!(
            "{label}.template: not a built-in template; use one of {}",
            names()
        ));
    };
    let template: Template = serde_json::from_str(json)
        .map_err(|e| format!("{label}.template: the built-in template does not load ({e})"))?;
    let scheme = service.scheme.get_or_insert(template.scheme);
    if let Some(default) = template.host {
        // A port override (including :80) doesn't change the destination host.
        let host = service.host.as_deref().unwrap_or(&default);
        if scheme.eq_ignore_ascii_case("http")
            && host.split(':').next() == default.split(':').next()
        {
            return Err(format!(
                "{label}.scheme: the template's default host requires TLS"
            ));
        }
        service.host.get_or_insert(default);
    }
    if let Some(to) = &mut service.credential
        && to.mint.is_none() && !to.has_placement()
    {
        let from = template.credential;
        to.placement = from.placement;
        to.header = from.header;
        to.prefix = from.prefix;
        to.param = from.param;
        to.template = from.template;
        to.user = from.user;
    }
    if service.tools.is_none() {
        // Only inherited tools are capped. Explicit tools are the operator's policy.
        let mut tools = template.tools;
        for tool in &mut tools {
            tool.permission = tool.permission.stricter(service.permission);
        }
        service.tools = Some(tools);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{Permission, Placement, Service, Source, TrustConfig};
    use super::*;

    fn template(name: &str) -> Template {
        let (_, json) = TEMPLATES
            .iter()
            .find(|(known, _)| *known == name)
            .expect(name);
        serde_json::from_str(json).expect(name)
    }

    /// One service from `template`, with `extra` fields and a file source
    /// unless `extra` sets the credential.
    fn service(template: &str, extra: &str) -> Result<Service, String> {
        with_permission(template, "approval", extra)
    }

    fn with_permission(template: &str, permission: &str, extra: &str) -> Result<Service, String> {
        let credential = if extra.contains("\"credential\"") {
            String::new()
        } else {
            r#","credential":{"value_file":"tok"}"#.to_string()
        };
        let json = format!(
            r#"{{"vaults":[{{"name":"a","services":[{{"name":"s","template":"{template}","permission":"{permission}"{credential}{extra}}}]}}]}}"#
        );
        TrustConfig::parse(json.as_bytes()).map(|cfg| cfg.vaults[0].services[0].clone())
    }

    #[test]
    fn every_template_loads_and_holds_no_source_or_deployment() {
        let mut seen = Vec::new();
        for (name, json) in TEMPLATES {
            assert!(!seen.contains(name), "{name} is listed twice");
            seen.push(*name);
            assert!(crate::secrets::valid_name(name), "{name}");
            let parsed = template(name);
            assert!(
                parsed.credential.value_file.is_none()
                    && parsed.credential.secret.is_none()
                    && parsed.credential.oauth.is_none(),
                "{name} names a credential source"
            );
            assert!(!parsed.tools.is_empty(), "{name} has no tools");
            for word in [
                "example",
                "localhost",
                "value_file",
                "\"secret\"",
                "\"oauth\"",
            ] {
                assert!(!json.contains(word), "{name} has {word}");
            }
            let extra = if parsed.host.is_some() {
                ""
            } else {
                r#","host":"api.example.com""#
            };
            let service = service(name, extra).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                service.credential().expect("credential").source,
                Source::File("tok".into())
            );
            assert_eq!(service.permission, Permission::Approval);
            assert_eq!(service.tools.len(), parsed.tools.len(), "{name}");
        }
        let mut sorted = seen.clone();
        sorted.sort_unstable();
        assert_eq!(seen, sorted, "keep the list in name order");
    }

    #[test]
    fn built_in_destinations_placements_and_tool_policies() {
        use Permission::{Always, Approval, Never};
        let header = |name: &str, prefix: &str| Placement::Header {
            name: name.into(),
            prefix: prefix.into(),
        };
        let bearer = header("authorization", "Bearer ");
        let expected = [
            (
                "anthropic",
                Some("api.anthropic.com"),
                header("x-api-key", ""),
                vec![
                    ("models", "GET HEAD", "/v1/models*", Always),
                    ("messages", "POST", "/v1/messages", Always),
                    ("count-tokens", "POST", "/v1/messages/count_tokens", Always),
                    (
                        "batches",
                        "GET POST DELETE",
                        "/v1/messages/batches*",
                        Approval,
                    ),
                ],
            ),
            (
                "github",
                Some("api.github.com"),
                bearer.clone(),
                vec![
                    ("read", "GET HEAD", "*", Always),
                    ("write", "POST PUT PATCH DELETE", "*", Approval),
                ],
            ),
            (
                "gitlab",
                Some("gitlab.com"),
                header("private-token", ""),
                vec![
                    ("read", "GET HEAD", "/api/v4/*", Always),
                    ("write", "POST PUT PATCH DELETE", "/api/v4/*", Approval),
                    ("graphql", "POST", "/api/graphql", Approval),
                ],
            ),
            (
                "home-assistant",
                None,
                bearer.clone(),
                vec![
                    ("read", "GET", "/api/*", Always),
                    ("write", "POST DELETE", "/api/*", Approval),
                ],
            ),
            (
                "openai",
                Some("api.openai.com"),
                bearer,
                vec![
                    ("models", "GET HEAD", "/v1/models*", Always),
                    ("responses", "POST", "/v1/responses", Always),
                    ("chat", "POST", "/v1/chat/completions", Always),
                    ("embeddings", "POST", "/v1/embeddings", Always),
                ],
            ),
            (
                "proxmox",
                None,
                header("authorization", "PVEAPIToken="),
                vec![
                    ("read", "GET", "/api2/json/*", Always),
                    ("write", "POST PUT DELETE", "/api2/json/*", Approval),
                ],
            ),
            (
                "telegram",
                Some("api.telegram.org"),
                Placement::PathTemplate {
                    before: "/bot".into(),
                    after: String::new(),
                },
                vec![
                    ("read", "GET POST", "/get*", Always),
                    ("send", "POST", "/send*", Approval),
                ],
            ),
        ];
        assert_eq!(expected.len(), TEMPLATES.len());
        let reference = include_str!("../../../docs/reference/templates.md");
        for (name, expected_host, placement, tools) in expected {
            // Pin the credential destination independently of both the JSON and the docs.
            assert_eq!(
                template(name).host.as_deref(),
                expected_host,
                "{name} default host"
            );
            let (host, extra) = match expected_host {
                Some(host) => {
                    assert!(
                        reference.contains(&format!("| `{name}` | `{host}` |")),
                        "{name} documented host"
                    );
                    (host, "")
                }
                None => {
                    assert!(
                        reference.contains(&format!("| `{name}` | None: set `host` |")),
                        "{name} documented host"
                    );
                    let err = service(name, "").expect_err(name);
                    assert!(err.contains(".host: required"), "{name}: {err}");
                    ("api.example.com", r#","host":"api.example.com""#)
                }
            };
            for (permission, cap) in [("always", Always), ("approval", Approval), ("never", Never)]
            {
                let svc = with_permission(name, permission, extra).expect(name);
                assert_eq!(svc.host, host, "{name} parsed host");
                assert_eq!(svc.scheme, "https", "{name}");
                assert_eq!(
                    svc.credential().expect("credential").placement,
                    placement,
                    "{name}"
                );
                assert_eq!(svc.tools.len(), tools.len(), "{name}");
                for (tool, &(id, methods, path, default)) in svc.tools.iter().zip(&tools) {
                    assert_eq!(tool.name, id, "{name}");
                    assert_eq!(tool.methods.join(" "), methods, "{name} {id}");
                    assert_eq!(tool.path, path, "{name} {id}");
                    assert_eq!(
                        tool.permission,
                        default.stricter(cap),
                        "{name} {id} at {permission}"
                    );
                }
            }
        }
    }

    #[test]
    fn default_hosts_require_tls_even_when_explicit() {
        for &(name, _) in TEMPLATES {
            let Some(host) = template(name).host else {
                service(name, r#","host":"api.example.com","scheme":"http""#).expect(name);
                continue;
            };
            for extra in [
                r#","scheme":"http""#.to_string(),
                format!(r#","host":"{host}","scheme":"http""#),
                format!(r#","host":"{host}:80","scheme":"HTTP""#),
                format!(r#","host":"{host}:8080","scheme":"http""#),
            ] {
                let err = service(name, &extra).expect_err(name);
                assert_eq!(
                    err,
                    "vaults[0].services[0].scheme: the template's default host requires TLS"
                );
            }
        }
    }

    #[test]
    fn a_template_fills_host_scheme_placement_and_tools() {
        let github = service("github", "").expect("github");
        assert_eq!(github.host, "api.github.com");
        assert_eq!(github.scheme, "https");
        assert_eq!(
            github.credential().expect("credential").placement,
            Placement::Header {
                name: "authorization".into(),
                prefix: "Bearer ".into(),
            }
        );
        let tools: Vec<_> = github.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(tools, ["read", "write"]);
        assert!(github.rules.is_empty());

        let telegram =
            service("telegram", r#","credential":{"secret":"BOT_TOKEN"}"#).expect("telegram");
        assert_eq!(
            telegram.credential().expect("credential").source,
            Source::SecretStore("BOT_TOKEN".into())
        );
        assert_eq!(
            telegram.credential().expect("credential").placement,
            Placement::PathTemplate {
                before: "/bot".into(),
                after: String::new(),
            }
        );
    }

    #[test]
    fn fields_the_service_sets_win() {
        let gitlab = service(
            "gitlab",
            r#","host":"git.example.com:8443","scheme":"http","rules":[{"name":"no-admin","path":"/api/v4/admin/*","action":"block"}]"#,
        )
        .expect("gitlab");
        assert_eq!(gitlab.host, "git.example.com:8443");
        assert_eq!(gitlab.scheme, "http");
        assert_eq!(gitlab.tools.len(), 3, "the template's tools stay");
        assert_eq!(gitlab.rules.len(), 1, "rules are only the service's");

        let own_tools = service(
            "github",
            r#","tools":[{"name":"issues","methods":["GET"],"path":"/repos/*/issues*","permission":"always"}]"#,
        )
        .expect("own tools");
        assert_eq!(own_tools.tools.len(), 1);
        assert_eq!(own_tools.tools[0].name, "issues");
        assert_eq!(own_tools.tools[0].permission, Permission::Always);

        let no_tools = service("github", r#","tools":[]"#).expect("no tools");
        assert!(
            no_tools.tools.is_empty(),
            "an empty list replaces the template's tools, so the permission decides"
        );

        let own_placement = service(
            "github",
            r#","credential":{"header":"authorization","prefix":"token ","secret":"GH_TOKEN"}"#,
        )
        .expect("own placement");
        assert_eq!(
            own_placement.credential().expect("credential").placement,
            Placement::Header {
                name: "authorization".into(),
                prefix: "token ".into(),
            }
        );
        assert_eq!(own_placement.host, "api.github.com");
    }

    #[test]
    fn a_placement_is_taken_whole_or_not_at_all() {
        let err = service(
            "github",
            r#","credential":{"prefix":"token ","value_file":"tok"}"#,
        )
        .expect_err("a prefix without a header");
        assert!(
            err.contains("services[0].credential.header: required"),
            "{err}"
        );

        let query = service(
            "github",
            r#","credential":{"placement":"query","param":"access_token","value_file":"tok"}"#,
        )
        .expect("query");
        assert_eq!(
            query.credential().expect("credential").placement,
            Placement::Query {
                param: "access_token".into()
            }
        );
    }

    #[test]
    fn a_template_never_supplies_the_source_or_the_permission() {
        let err = TrustConfig::parse(
            br#"{"vaults":[{"name":"a","services":[{"name":"s","template":"github","permission":"always"}]}]}"#,
        )
        .expect_err("no credential");
        assert!(err.contains("credential"), "{err}");

        let err = TrustConfig::parse(
            br#"{"vaults":[{"name":"a","services":[{"name":"s","template":"github","credential":{"value_file":"tok"}}]}]}"#,
        )
        .expect_err("no permission");
        assert!(err.contains("permission"), "{err}");

        let err = service("github", r#","credential":{}"#).expect_err("no source");
        assert!(
            err.contains("exactly one of value_file, secret, or oauth"),
            "{err}"
        );
    }

    #[test]
    fn a_self_hosted_template_needs_a_host() {
        for name in ["proxmox", "home-assistant"] {
            let err = service(name, "").expect_err(name);
            assert!(err.contains("services[0].host: required"), "{name}: {err}");
            assert!(err.contains("no default host"), "{name}: {err}");
            let ok = service(name, r#","host":"app.example.com:8443""#).expect(name);
            assert_eq!(ok.host, "app.example.com:8443");
            assert_eq!(ok.scheme, "https");
        }
    }

    #[test]
    fn without_a_template_host_and_scheme_are_required() {
        let err = TrustConfig::parse(
            br#"{"vaults":[{"name":"a","services":[{"name":"s","scheme":"https","credential":{"header":"authorization","value_file":"tok"},"permission":"always"}]}]}"#,
        )
        .expect_err("no host");
        assert!(err.contains("services[0].host: required"), "{err}");
        assert!(!err.contains("template"), "{err}");
        let err = TrustConfig::parse(
            br#"{"vaults":[{"name":"a","services":[{"name":"s","host":"api.example.com","credential":{"header":"authorization","value_file":"tok"},"permission":"always"}]}]}"#,
        )
        .expect_err("no scheme");
        assert!(err.contains("services[0].scheme: required"), "{err}");
    }

    #[test]
    fn an_unknown_template_is_refused_without_echoing_it() {
        let misplaced = "0123456789abcdef0123456789abcdef";
        let err = service(misplaced, "").expect_err("unknown");
        assert!(
            err.contains("services[0].template: not a built-in template"),
            "{err}"
        );
        assert!(err.contains("github"), "{err}");
        assert!(!err.contains(misplaced), "{err}");
    }

    #[test]
    fn two_services_from_one_template_need_their_own_hosts() {
        let err = TrustConfig::parse(
            br#"{"vaults":[{"name":"a","services":[
                {"name":"one","template":"github","credential":{"value_file":"a"},"permission":"always"},
                {"name":"two","template":"github","credential":{"value_file":"b"},"permission":"always"}
            ]}]}"#,
        )
        .expect_err("same host");
        assert!(err.contains("host api.github.com is used twice"), "{err}");
    }

    #[test]
    fn template_proxy_calls_keep_credentials_out_of_process_logs() {
        // Capture the actual proxy's stderr without redirecting other tests' output.
        let filter = "console::config::templates::tests::proxied::";
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--no-capture", filter])
            .output()
            .expect("run proxy cases");
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(filter), "no proxy cases ran");
        for log in [stdout, String::from_utf8_lossy(&output.stderr)] {
            assert!(!log.contains(proxied::CODE_VALUE));
            assert!(!log.contains("templated-bot-value"));
            assert!(
                crate::util::scrub_hex_runs(&log) == log,
                "token-like output"
            );
        }
    }

    /// Templated services through the proxy: the value goes where the
    /// template says, the template's tools decide, and the value stays out
    /// of the listing, the pages, the push, the errors, and the audit log.
    mod proxied {
        use std::collections::HashMap;
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::Arc;
        use std::time::Duration;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::sync::mpsc::{self, UnboundedReceiver};
        use zeroize::Zeroizing;

        use crate::bws::SecretSource;
        use crate::console::config::{Permission, TrustConfig};
        use crate::console::{ApprovalState, Console, OpenOpts};
        use crate::push::{Notifier, Recorder};
        use crate::testutil::temp_dir;

        pub(super) const CODE_VALUE: &str = "templated-code-value";
        const BOT_VALUE: &str = "123:templated-bot-value";

        struct Store(HashMap<String, String>);

        impl SecretSource for Store {
            fn fetch<'a>(
                &'a self,
                name: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<Zeroizing<String>, String>> + Send + 'a,
                >,
            > {
                let result = self
                    .0
                    .get(name)
                    .cloned()
                    .map(Zeroizing::new)
                    .ok_or_else(|| "secret store: secret was not found".to_string());
                Box::pin(async move { result })
            }
        }

        /// Record requests upstream rather than reflecting credentials to the client.
        async fn upstream() -> (u16, UnboundedReceiver<String>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
            let port = listener.local_addr().expect("addr").port();
            let (sent, received) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let sent = sent.clone();
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 1024];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match sock.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let text = String::from_utf8_lossy(&buf).to_string();
                        let header = |name: &str| {
                            text.lines()
                                .find_map(|line| {
                                    let (key, value) = line.split_once(':')?;
                                    key.eq_ignore_ascii_case(name)
                                        .then(|| value.trim().to_string())
                                })
                                .unwrap_or_default()
                        };
                        let target = text.split(' ').nth(1).unwrap_or("").to_string();
                        let _ = sent.send(format!(
                            "target={target}\nauth={}\n",
                            header("authorization")
                        ));
                        let response =
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(response).await;
                    });
                }
            });
            (port, received)
        }

        struct Run {
            console: Arc<Console>,
            proxy: std::net::SocketAddr,
            token: String,
            code: u16,
            bot: u16,
            code_requests: UnboundedReceiver<String>,
            bot_requests: UnboundedReceiver<String>,
            push: Arc<Recorder>,
            state: std::path::PathBuf,
        }

        async fn start(code_permission: &str) -> Run {
            let (code, code_requests) = upstream().await;
            let (bot, bot_requests) = upstream().await;
            let json = format!(
                r#"{{"vaults":[{{"name":"lab","services":[
                    {{"name":"code","template":"github","host":"127.0.0.1:{code}","scheme":"http","credential":{{"secret":"CODE_TOKEN"}},"permission":"{code_permission}"}},
                    {{"name":"bot","template":"telegram","host":"127.0.0.1:{bot}","scheme":"http","credential":{{"value_file":"bot.token"}},"permission":"always"}}
                ]}}]}}"#
            );
            let config = TrustConfig::parse(json.as_bytes()).expect("config");
            let state = temp_dir("boopie-template-state");
            let creds = temp_dir("boopie-template-creds");
            {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(creds.join("bot.token"))
                    .expect("credential");
                writeln!(file, "{BOT_VALUE}").expect("write");
            }
            let push = Arc::new(Recorder::default());
            let mut opts = OpenOpts::new("https://boopie.example.com", "127.0.0.1:9");
            opts.approval_wait = Duration::from_secs(3);
            opts.notifier = Some(Arc::clone(&push) as Arc<dyn Notifier>);
            opts.secret_store = Some(Arc::new(Store(
                [("CODE_TOKEN".to_string(), CODE_VALUE.to_string())].into(),
            )) as Arc<dyn SecretSource>);
            let console = Console::open(config, &state, &creds, opts).expect("console");
            let id = console
                .create_session(
                    "agent",
                    "a@example.com",
                    "lab",
                    &["code".into(), "bot".into()],
                    2,
                )
                .expect("session");
            let token = console.take_reveal(&id, "a@example.com").expect("token");
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
            let proxy = listener.local_addr().expect("proxy addr");
            let background = Arc::clone(&console);
            tokio::spawn(async move { crate::console::proxy::serve(background, listener).await });
            Run {
                console,
                proxy,
                token,
                code,
                bot,
                code_requests,
                bot_requests,
                push,
                state,
            }
        }

        async fn send(proxy: std::net::SocketAddr, request: String) -> String {
            let mut sock = TcpStream::connect(proxy).await.expect("connect");
            sock.write_all(request.as_bytes()).await.expect("write");
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await.expect("read");
            String::from_utf8(buf).expect("utf-8")
        }

        fn request(run: &Run, method: &str, port: u16, path: &str) -> String {
            let length = if method == "POST" {
                "Content-Length: 0\r\n"
            } else {
                ""
            };
            let target = if port == 0 {
                path.to_string()
            } else {
                format!("http://127.0.0.1:{port}{path}")
            };
            format!(
                "{method} {target} HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {}\r\n{length}Connection: close\r\n\r\n",
                run.token
            )
        }

        async fn page(console: &Arc<Console>, path: &str) -> String {
            use http_body_util::BodyExt;
            use tower::ServiceExt;
            let req = http::Request::builder()
                .method("GET")
                .uri(path)
                .header(crate::gate::APPROVER_HEADER, "a@example.com")
                .body(boopie_console_server::server::body::RequestBody::new(
                    http_body_util::Empty::<bytes::Bytes>::new(),
                ))
                .expect("request");
            let resp = crate::console::router(Arc::clone(console))
                .oneshot(req)
                .await
                .expect("infallible");
            assert_eq!(resp.status(), 200, "{path}");
            let bytes = resp.into_body().collect().await.expect("body").to_bytes();
            String::from_utf8(bytes.to_vec()).expect("utf-8")
        }

        #[tokio::test]
        async fn templated_services_inject_where_the_template_says_and_never_show_it() {
            let mut run = start("always").await;
            let read = send(run.proxy, request(&run, "GET", run.code, "/repos/o/r")).await;
            assert!(read.starts_with("HTTP/1.1 200 "), "{read}");
            assert_eq!(
                run.code_requests.try_recv().expect("read"),
                format!("target=/repos/o/r\nauth=Bearer {CODE_VALUE}\n")
            );

            let me = send(run.proxy, request(&run, "GET", run.bot, "/getMe")).await;
            assert!(me.starts_with("HTTP/1.1 200 "), "{me}");
            assert_eq!(
                run.bot_requests.try_recv().expect("bot"),
                format!("target=/bot{BOT_VALUE}/getMe\nauth=\n")
            );
            check_approval(
                &mut run,
                "POST",
                "/repos/o/r/issues",
                Permission::Always,
                vec![read, me],
            )
            .await;
        }

        #[tokio::test]
        async fn service_approval_holds_even_a_template_read() {
            let mut run = start("approval").await;
            check_approval(
                &mut run,
                "GET",
                "/repos/o/r",
                Permission::Approval,
                Vec::new(),
            )
            .await;
        }

        async fn check_approval(
            run: &mut Run,
            method: &str,
            path: &str,
            read_permission: Permission,
            mut shown: Vec<String>,
        ) {
            let other = send(run.proxy, request(run, "POST", run.bot, "/deleteMessage")).await;
            assert!(
                other.starts_with("HTTP/1.1 403 "),
                "a path no template tool covers is never: {other}"
            );
            shown.push(other);

            let held = tokio::spawn(send(run.proxy, request(run, method, run.code, path)));
            let approval = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Some(a) = run
                        .console
                        .approvals()
                        .into_iter()
                        .find(|a| a.state == ApprovalState::Waiting)
                    {
                        break a;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("request held for approval");
            assert_eq!(approval.service, "code");
            assert_eq!(approval.path, path);
            assert!(run.code_requests.is_empty(), "forwarded before approval");
            assert!(!held.is_finished());
            shown.push(page(&run.console, &format!("/approvals/{}", approval.id)).await);
            run.console
                .decide_approval(&approval.id, "a@example.com", true)
                .expect("approve");
            let response = held.await.expect("task");
            assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
            shown.push(response);
            assert_eq!(
                run.code_requests.try_recv().expect("approved"),
                format!("target={path}\nauth=Bearer {CODE_VALUE}\n")
            );

            let listing = send(run.proxy, request(run, "GET", 0, "/.boopie/v1/session")).await;
            assert!(listing.starts_with("HTTP/1.1 200 "), "{listing}");
            let body = listing.split_once("\r\n\r\n").expect("body").1;
            let report: crate::agent_api::SessionReport =
                serde_json::from_str(body).expect("report");
            let tools: Vec<Vec<&str>> = report
                .services
                .iter()
                .map(|s| s.tools.iter().map(|t| t.name.as_str()).collect())
                .collect();
            assert_eq!(tools, [vec!["read", "write"], vec!["read", "send"]]);
            assert_eq!(report.services[0].tools[0].permission, read_permission);
            assert_eq!(report.services[0].tools[1].permission, Permission::Approval);
            for needle in [
                "CODE_TOKEN",
                "bot.token",
                "Bearer",
                "/bot",
                "template",
                "github",
            ] {
                assert!(!body.contains(needle), "{needle} in {body}");
            }
            shown.push(listing);

            let pushes = run.push.take();
            assert_eq!(pushes.len(), 1);
            for push in pushes {
                shown.push(push.title);
                shown.push(push.body);
                shown.extend(push.click);
            }
            shown.push(page(&run.console, "/").await);
            shown.push(
                std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE))
                    .expect("audit log"),
            );
            for text in shown {
                for value in [
                    CODE_VALUE,
                    BOT_VALUE,
                    "templated-bot-value",
                    run.token.as_str(),
                ] {
                    assert!(
                        !text.contains(value),
                        "credential or session token was shown"
                    );
                }
            }
        }
    }
}
