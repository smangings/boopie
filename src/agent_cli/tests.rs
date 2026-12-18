use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::console::{Console, OpenOpts, TrustConfig, serve_proxy};
use crate::testutil::temp_dir;

const CREDENTIAL: &str = "credential-value-canary";

struct Lab {
    console: Arc<Console>,
    env: AgentEnv,
    token: String,
    id: String,
    port: u16,
    hits: Arc<AtomicUsize>,
    state: PathBuf,
}

fn write_private(path: &Path, text: &str) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("file");
    writeln!(file, "{text}").expect("write");
}

async fn lab() -> Lab {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("upstream");
    let port = upstream.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await;
        }
    });
    let state = temp_dir("agent-cli-state");
    let creds = temp_dir("agent-cli-creds");
    write_private(&creds.join("up.token"), CREDENTIAL);
    let json = format!(
        r#"{{"rules":[{{"name":"no-private","path":"/private/*","action":"block"}}],
          "vaults":[{{"name":"lab","services":[
            {{"name":"up","host":"127.0.0.1:{port}","scheme":"http",
              "credential":{{"header":"authorization","prefix":"Bearer ","value_file":"up.token"}},
              "permission":"approval",
              "tools":[
                {{"name":"read","methods":["GET","HEAD"],"path":"/v1/*","permission":"always"}},
                {{"name":"write","methods":["POST"],"path":"/v1/*","permission":"approval"}}
              ],
              "rules":[
                {{"name":"no-admin","path":"/admin/*","action":"block"}},
                {{"name":"once","methods":["GET"],"path":"/v1/once","action":"rate_limit","max_requests":1,"window_secs":86400}}
              ]}},
            {{"name":"other","host":"other.example.com","scheme":"https",
              "credential":{{"header":"x-api-key","value_file":"up.token"}},
              "permission":"never"}}
        ]}}]}}"#
    );
    let config = TrustConfig::parse(json.as_bytes()).expect("config");
    let opts = OpenOpts::new("https://boopie.example.com", "127.0.0.1:9");
    let console = Console::open(config, &state, &creds, opts).expect("console");
    let id = console
        .create_session("agent", "a@example.com", "lab", &["up".into()], 2)
        .expect("session");
    let token = console.take_reveal(&id, "a@example.com").expect("token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy");
    let proxy = listener.local_addr().expect("proxy addr");
    let background = Arc::clone(&console);
    tokio::spawn(async move { serve_proxy(background, listener).await });
    let session_dir = temp_dir("agent-cli-session");
    let session_file = session_dir.join("session");
    write_private(&session_file, &token);
    let env = AgentEnv {
        proxy_url: Some(format!("http://{proxy}")),
        session_file: Some(session_file.to_string_lossy().into_owned()),
        session: None,
    };
    Lab {
        console,
        env,
        token,
        id,
        port,
        hits,
        state,
    }
}

async fn ran(env: &AgentEnv, command: Command, format: Format) -> Ran {
    let env = env.clone();
    tokio::task::spawn_blocking(move || run_command(&env, &command, format))
        .await
        .expect("join")
}

fn status_json(out: &Ran) -> serde_json::Value {
    serde_json::from_str(&out.stdout).expect("status json")
}

fn check_cmd(lab: &Lab, method: &str, path: &str) -> Command {
    Command::Check {
        method: method.into(),
        url: format!("http://127.0.0.1:{}{path}", lab.port),
    }
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

#[test]
fn arguments_and_output_formats_parse() {
    let words = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let parsed = parse_args("status", &words(&["-o", "tsv"])).expect("status");
    assert_eq!(parsed.command, Command::Status);
    assert_eq!(parsed.format, Some(Format::Tsv));
    let parsed = parse_args("services", &words(&["up", "--output=json"])).expect("services");
    assert_eq!(
        parsed.command,
        Command::Services {
            name: Some("up".into())
        }
    );
    assert_eq!(parsed.format, Some(Format::Json));
    let parsed = parse_args(
        "check",
        &words(&["--output", "none", "get", "http://api.example.com/v1"]),
    )
    .expect("check");
    assert_eq!(
        parsed.command,
        Command::Check {
            method: "GET".into(),
            url: "http://api.example.com/v1".into()
        }
    );
    assert_eq!(parsed.format, Some(Format::None));
    assert_eq!(parse_args("status", &[]).expect("plain").format, None);
    for bad in [
        ("status", words(&["extra"])),
        ("status", words(&["-o", "yaml"])),
        ("status", words(&["-o"])),
        ("status", words(&["-o", "json", "-o", "tsv"])),
        ("services", words(&["a", "b"])),
        ("check", words(&["GET"])),
        ("check", words(&["--verbose", "GET", "http://x"])),
    ] {
        assert!(parse_args(bad.0, &bad.1).is_err(), "{bad:?}");
    }
}

#[tokio::test]
async fn status_reports_an_open_session_in_every_format() {
    let lab = lab().await;
    let out = ran(&lab.env, Command::Status, Format::Json).await;
    assert_eq!(out.code, exit::OK, "{}{}", out.stdout, out.stderr);
    let json = status_json(&out);
    assert_eq!(json["state"], "open");
    assert_eq!(json["proxy"], "up");
    assert_eq!(json["token_source"], "BOOPIE_SESSION_FILE");
    assert_eq!(json["session"]["id"], lab.id.as_str());
    assert_eq!(json["session"]["vault"], "lab");
    assert_eq!(json["session"]["state"], "open");
    assert_eq!(json["session"]["services"], 1);

    let table = ran(&lab.env, Command::Status, Format::Table).await;
    assert_eq!(table.code, exit::OK);
    assert!(table.stdout.contains("STATE"), "{}", table.stdout);
    assert!(table.stdout.contains("VAULT"), "{}", table.stdout);
    assert!(table.stdout.contains("(in "), "{}", table.stdout);

    let tsv = ran(&lab.env, Command::Status, Format::Tsv).await;
    let lines: Vec<&str> = tsv.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", tsv.stdout);
    assert!(
        lines[0].starts_with("state\tproxy_url\tproxy\t"),
        "{}",
        lines[0]
    );
    assert!(lines[1].starts_with("open\t"), "{}", lines[1]);
    assert_eq!(lines[0].split('\t').count(), lines[1].split('\t').count());

    let none = ran(&lab.env, Command::Status, Format::None).await;
    assert_eq!(none.code, exit::OK);
    assert!(none.stdout.is_empty() && none.stderr.is_empty());
}

#[tokio::test]
async fn status_says_what_is_missing() {
    let lab = lab().await;
    let unset = ran(&AgentEnv::default(), Command::Status, Format::Json).await;
    assert_eq!(unset.code, exit::USAGE);
    assert_eq!(status_json(&unset)["state"], "not_configured");
    assert_eq!(status_json(&unset)["proxy"], "unknown");

    let no_token = AgentEnv {
        proxy_url: lab.env.proxy_url.clone(),
        ..AgentEnv::default()
    };
    let out = ran(&no_token, Command::Status, Format::Json).await;
    assert_eq!(out.code, exit::USAGE);
    assert_eq!(status_json(&out)["state"], "not_configured");
    assert_eq!(status_json(&out)["proxy"], "up");

    let down = AgentEnv {
        proxy_url: Some(format!("http://127.0.0.1:{}", closed_port())),
        ..lab.env.clone()
    };
    let out = ran(&down, Command::Status, Format::Json).await;
    assert_eq!(out.code, exit::ERROR);
    assert_eq!(status_json(&out)["state"], "proxy_down");
    assert_eq!(status_json(&out)["proxy"], "down");

    let wrong = AgentEnv {
        proxy_url: lab.env.proxy_url.clone(),
        session_file: None,
        session: Some("0".repeat(64)),
    };
    let out = ran(&wrong, Command::Status, Format::Json).await;
    assert_eq!(out.code, exit::USAGE);
    assert_eq!(status_json(&out)["state"], "refused");
    assert_eq!(status_json(&out)["token_source"], "BOOPIE_SESSION");

    let malformed = AgentEnv {
        session: Some("not-a-token".into()),
        session_file: None,
        ..lab.env.clone()
    };
    let out = ran(&malformed, Command::Status, Format::Json).await;
    assert_eq!(out.code, exit::USAGE);
    assert!(!out.stdout.contains("not-a-token"), "{}", out.stdout);

    lab.console
        .stop_session(&lab.id, "a@example.com")
        .expect("end");
    let ended = ran(&lab.env, Command::Status, Format::Json).await;
    assert_eq!(ended.code, exit::USAGE);
    assert_eq!(status_json(&ended)["state"], "ended");
    assert_eq!(status_json(&ended)["session"]["services"], 0);
}

#[tokio::test]
async fn the_token_from_run_works_without_a_session_file() {
    let lab = lab().await;
    let inside_run = AgentEnv {
        proxy_url: lab.env.proxy_url.clone(),
        session_file: None,
        session: Some(lab.token.clone()),
    };
    let out = ran(&inside_run, Command::Status, Format::Json).await;
    assert_eq!(out.code, exit::OK, "{}", out.stderr);
    assert_eq!(status_json(&out)["token_source"], "BOOPIE_SESSION");
}

#[tokio::test]
async fn services_lists_the_session_and_finds_one_by_name() {
    let lab = lab().await;
    let out = ran(&lab.env, Command::Services { name: None }, Format::Json).await;
    assert_eq!(out.code, exit::OK, "{}", out.stderr);
    let list: Vec<ServiceInfo> = serde_json::from_str(&out.stdout).expect("services");
    assert_eq!(list.len(), 1, "a service outside the session was listed");
    assert_eq!(list[0].name, "up");
    assert_eq!(list[0].permission, Permission::Approval);
    assert_eq!(list[0].tools.len(), 2);
    assert_eq!(list[0].tools[0].methods, vec!["GET", "HEAD"]);
    assert_eq!(list[0].tools[0].permission, Permission::Always);

    let table = ran(&lab.env, Command::Services { name: None }, Format::Table).await;
    assert!(table.stdout.contains("SERVICE"), "{}", table.stdout);
    assert!(table.stdout.contains("TOOL"), "{}", table.stdout);
    assert!(table.stdout.contains("GET,HEAD"), "{}", table.stdout);

    let tsv = ran(&lab.env, Command::Services { name: None }, Format::Tsv).await;
    let lines: Vec<&str> = tsv.stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{}", tsv.stdout);
    assert!(
        lines.iter().all(|l| l.split('\t').count() == 8),
        "{}",
        tsv.stdout
    );
    assert!(lines[1].starts_with("up\t127.0.0.1:"), "{}", lines[1]);
    assert!(
        lines[2].contains("\tread\tGET,HEAD\t/v1/*\talways"),
        "{}",
        lines[2]
    );

    let one = ran(
        &lab.env,
        Command::Services {
            name: Some("up".into()),
        },
        Format::Json,
    )
    .await;
    assert_eq!(one.code, exit::OK);
    let missing = ran(
        &lab.env,
        Command::Services {
            name: Some("other".into()),
        },
        Format::Json,
    )
    .await;
    assert_eq!(missing.code, exit::NOT_FOUND);
    assert!(missing.stdout.is_empty());
    assert!(
        missing.stderr.contains("not a service"),
        "{}",
        missing.stderr
    );

    lab.console
        .grant(&lab.id, "a@example.com", "up", None, Permission::Always)
        .expect("grant");
    let out = ran(&lab.env, Command::Services { name: None }, Format::Json).await;
    let list: Vec<ServiceInfo> = serde_json::from_str(&out.stdout).expect("services");
    assert_eq!(list[0].permission, Permission::Always);
    assert_eq!(list[0].tools[1].permission, Permission::Always);

    lab.console
        .stop_session(&lab.id, "a@example.com")
        .expect("end");
    let ended = ran(&lab.env, Command::Services { name: None }, Format::Json).await;
    assert_eq!(ended.code, exit::USAGE);
    assert!(ended.stderr.contains("ended"), "{}", ended.stderr);
    assert_eq!(lab.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn check_exit_codes_follow_the_outcome() {
    let lab = lab().await;
    let cases = [
        ("GET", "/v1/items", exit::OK, "allow", 8),
        ("POST", "/v1/items", exit::OK, "approval", 8),
        ("GET", "/admin/x", exit::DENIED, "deny", 2),
        ("DELETE", "/v1/items", exit::DENIED, "deny", 8),
    ];
    for (method, path, code, outcome, step) in cases {
        let out = ran(&lab.env, check_cmd(&lab, method, path), Format::Json).await;
        assert_eq!(
            out.code, code,
            "{method} {path}: {}{}",
            out.stdout, out.stderr
        );
        let report: CheckReport = serde_json::from_str(&out.stdout).expect("report");
        assert_eq!(report.outcome.as_str(), outcome, "{method} {path}");
        assert_eq!(report.step, step, "{method} {path}");
    }
    let blocked = ran(&lab.env, check_cmd(&lab, "GET", "/admin/x"), Format::Table).await;
    assert!(blocked.stdout.contains("no-admin"), "{}", blocked.stdout);
    assert!(blocked.stdout.contains("block_rule"), "{}", blocked.stdout);
    let global = ran(&lab.env, check_cmd(&lab, "GET", "/private/x"), Format::Json).await;
    assert_eq!(global.code, exit::DENIED);
    let report: CheckReport = serde_json::from_str(&global.stdout).expect("report");
    assert_eq!(report.step, 2);
    assert_eq!(report.rule.as_deref(), Some("no-private"));
    assert_eq!(report.rule_scope.as_deref(), Some("global"));
    assert_eq!(report.message, "blocked by global rule no-private");
    let global = ran(
        &lab.env,
        check_cmd(&lab, "GET", "/private/x"),
        Format::Table,
    )
    .await;
    assert!(
        global
            .stdout
            .lines()
            .any(|line| line.starts_with("RULE SCOPE") && line.ends_with("global")),
        "{}",
        global.stdout
    );
    let tsv = ran(&lab.env, check_cmd(&lab, "GET", "/admin/x"), Format::Tsv).await;
    assert!(
        tsv.stdout.starts_with("outcome\tmethod\thost\tpath\t"),
        "{}",
        tsv.stdout
    );
    assert!(
        tsv.stdout
            .lines()
            .nth(1)
            .unwrap_or("")
            .starts_with("deny\tGET\t")
    );

    // Spend the limit with a real call, then check reports it.
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(lab.env.proxy_url.clone().expect("url")).expect("proxy"))
        .build()
        .expect("client");
    let first = client
        .get(format!("http://127.0.0.1:{}/v1/once", lab.port))
        .header("x-boopie-session", lab.token.as_str())
        .send()
        .await
        .expect("send");
    assert_eq!(first.status(), 200);
    let limited = ran(&lab.env, check_cmd(&lab, "GET", "/v1/once"), Format::Json).await;
    assert_eq!(limited.code, exit::DENIED);
    let report: CheckReport = serde_json::from_str(&limited.stdout).expect("report");
    assert_eq!(report.outcome, Outcome::RateLimited);
    assert_eq!(report.rule.as_deref(), Some("once"));
    assert!(report.retry_after.is_some());
    assert_eq!(
        lab.hits.load(Ordering::SeqCst),
        1,
        "a check reached the upstream"
    );

    let tls = ran(
        &lab.env,
        Command::Check {
            method: "GET".into(),
            url: format!("https://127.0.0.1:{}/v1/items", lab.port),
        },
        Format::Json,
    )
    .await;
    assert_eq!(tls.code, exit::USAGE);
    assert!(tls.stderr.contains("http://"), "{}", tls.stderr);

    lab.console
        .stop_session(&lab.id, "a@example.com")
        .expect("end");
    let ended = ran(&lab.env, check_cmd(&lab, "GET", "/v1/items"), Format::Json).await;
    assert_eq!(ended.code, exit::USAGE);
    assert!(
        lab.console.approvals().is_empty(),
        "check created an approval"
    );
}

#[tokio::test]
async fn commands_need_a_session() {
    let unset = AgentEnv::default();
    for command in [
        Command::Services { name: None },
        Command::Check {
            method: "GET".into(),
            url: "http://api.example.com/".into(),
        },
    ] {
        let out = ran(&unset, command, Format::Json).await;
        assert_eq!(out.code, exit::USAGE);
        assert!(out.stderr.contains("BOOPIE_PROXY_URL"), "{}", out.stderr);
    }
    let down = AgentEnv {
        proxy_url: Some(format!("http://127.0.0.1:{}", closed_port())),
        session_file: None,
        session: Some("ab".repeat(32)),
    };
    let out = ran(&down, Command::Services { name: None }, Format::Json).await;
    assert_eq!(out.code, exit::ERROR);
    assert!(out.stderr.contains("does not answer"), "{}", out.stderr);
}

/// No output, proxy reply, or audit line holds the session token, the
/// credential value, or the credential file name.
#[tokio::test]
async fn nothing_printed_or_logged_holds_the_token_or_the_credential() {
    let lab = lab().await;
    let mut seen = String::new();
    let wrong = AgentEnv {
        session: Some("0".repeat(64)),
        session_file: None,
        ..lab.env.clone()
    };
    let inside_run = AgentEnv {
        session: Some(lab.token.clone()),
        session_file: None,
        ..lab.env.clone()
    };
    let commands = [
        Command::Status,
        Command::Services { name: None },
        Command::Services {
            name: Some("missing".into()),
        },
        check_cmd(&lab, "GET", "/v1/items"),
        check_cmd(&lab, "POST", "/v1/items"),
        check_cmd(&lab, "GET", "/admin/root"),
        Command::Check {
            method: "GET".into(),
            url: "https://other.example.com/".into(),
        },
    ];
    for env in [&lab.env, &wrong, &inside_run] {
        for command in &commands {
            for format in [Format::Json, Format::Table, Format::Tsv] {
                let out = ran(env, command.clone(), format).await;
                seen.push_str(&out.stdout);
                seen.push_str(&out.stderr);
            }
        }
    }
    let proxy = lab.env.proxy_url.clone().expect("url");
    for (method, path, body) in [
        ("GET", SESSION_ROUTE, None),
        (
            "POST",
            CHECK_ROUTE,
            Some(r#"{"method":"GET","url":"http://other.example.com/"}"#),
        ),
        ("GET", "/.boopie/v1/none", None),
    ] {
        let proxy = proxy.clone();
        let token = lab.token.clone();
        let reply = tokio::task::spawn_blocking(move || {
            call(&proxy, method, path, Some(&token), body.map(str::as_bytes))
        })
        .await
        .expect("join");
        let reply = match reply {
            Ok(reply) => reply,
            Err(e) => panic!("{method} {path}: {}", e.message()),
        };
        seen.push_str(&String::from_utf8_lossy(&reply.body));
    }
    lab.console
        .stop_session(&lab.id, "a@example.com")
        .expect("end");
    for command in &commands {
        let out = ran(&lab.env, command.clone(), Format::Json).await;
        seen.push_str(&out.stdout);
        seen.push_str(&out.stderr);
    }
    assert!(seen.contains("open") && seen.contains("ended"), "{seen}");
    assert!(
        !seen.contains(&lab.token),
        "a command printed the session token"
    );
    assert!(
        !seen.contains(CREDENTIAL),
        "a command printed the credential"
    );
    assert!(
        !seen.contains("up.token"),
        "a command named the credential file"
    );
    let audit = std::fs::read_to_string(lab.state.join("audit.log")).expect("audit");
    assert!(!audit.is_empty());
    assert!(!audit.contains(&lab.token), "the audit log holds the token");
    assert!(
        !audit.contains(CREDENTIAL),
        "the audit log holds the credential"
    );
}

/// Something that is not boopie answers at the proxy address and echoes the
/// token back. It is not printed, and its control characters do not reach
/// the terminal.
#[tokio::test]
async fn text_from_the_proxy_cannot_print_the_token_or_move_the_cursor() {
    let token = "cd".repeat(32);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let echoed = token.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let report = serde_json::json!({
                "id": echoed,
                "label": format!("x\u{1b}[2J{echoed}"),
                "vault": "lab",
                "state": "open",
                "ends_unix": 4_000_000_000u64,
                "ends": "2096-10-02T07:06:40Z",
                "services": [],
            })
            .to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{report}",
                report.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    let env = AgentEnv {
        proxy_url: Some(format!("http://{addr}")),
        session_file: None,
        session: Some(token.clone()),
    };
    for format in [Format::Json, Format::Table, Format::Tsv] {
        let out = ran(&env, Command::Status, format).await;
        assert!(!out.stdout.contains(&token), "{}", out.stdout);
        assert!(out.stdout.contains("[token]"), "{}", out.stdout);
        if format != Format::Json {
            assert!(!out.stdout.contains('\u{1b}'), "{}", out.stdout);
        }
    }
}

#[tokio::test]
async fn request_parses_one_target_and_never_prints_a_reflected_failure() {
    let args = [
        "--service",
        "api",
        "--for",
        "1m",
        "--reason",
        "Review inventory",
        "-o",
        "json",
    ]
    .map(str::to_owned);
    let parsed = parse_args("request", &args).expect("request");
    assert_eq!(parsed.format, Some(Format::Json));
    assert!(!format!("{parsed:?}").contains("inventory"));
    for duplicate in ["--service", "--reason", "--for", "--output"] {
        let mut bad = args.to_vec();
        bad.extend([duplicate.into(), "private".into()]);
        let error = parse_args("request", &bad).expect_err("duplicate");
        assert!(!error.contains("private") && !error.contains("inventory"));
    }
    let token = crate::util::random_hex(32);
    let mut bad = args.clone();
    bad[5] = token.clone();
    assert!(
        !parse_args("request", &bad)
            .expect_err("token")
            .contains(&token)
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let env = AgentEnv {
        proxy_url: Some(format!(
            "http://{}",
            listener.local_addr().expect("address")
        )),
        session: Some(token.clone()),
        session_file: None,
    };
    let task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("request");
        let mut buf = vec![];
        let mut chunk = [0; 4096];
        while !buf.ends_with(b"}") {
            let n = sock.read(&mut chunk).await.expect("read");
            assert_ne!(n, 0);
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = format!("{token} {CREDENTIAL} Review inventory");
        let reply = format!(
            "HTTP/1.1 403 Forbidden\r\nX-Boopie-Decision: approval_timeout\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(reply.as_bytes()).await.expect("reply");
    });
    let out = ran(&env, parsed.command, Format::Json).await;
    task.await.expect("server");
    assert_eq!(out.code, exit::DENIED);
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, "boopie: approval timed out\n");
}

#[test]
fn replies_are_parsed_strictly() {
    let reply = parse_reply(
        b"HTTP/1.1 403 Forbidden\r\nX-Boopie-Decision: denied\r\nContent-Length: 6\r\n\r\ndenied",
    )
    .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(reply.status, 403);
    assert_eq!(reply.decision, Some(Decision::Denied));
    assert_eq!(reply.body, b"denied");
    assert!(parse_reply(b"SSH-2.0-OpenSSH\r\n\r\n").is_err());
    assert!(parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort").is_err());
    let (code, _) = refused(
        &parse_reply(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .unwrap_or_else(|e| panic!("{}", e.message())),
    );
    assert_eq!(code, exit::ERROR);
}

#[test]
fn relative_times_read_naturally() {
    assert_eq!(relative(1_000 + 7_380, 1_000), "in 2h 3m");
    assert_eq!(relative(1_000, 1_000 + 120), "2m ago");
    assert_eq!(relative(1_000 + 90_000, 1_000), "in 1d 1h");
}

#[test]
fn a_listing_prints_names_permissions_and_variables_in_every_format() {
    use crate::secret_protocol::{ListedBundle, ListedSecret, Mapping};
    let listing = Listing {
        secrets: vec![
            ListedSecret {
                name: "NPM_TOKEN".into(),
                permission: Permission::Always,
            },
            ListedSecret {
                name: "DEPLOY_KEY".into(),
                permission: Permission::Approval,
            },
        ],
        bundles: vec![ListedBundle {
            name: "deploy".into(),
            permission: Permission::Approval,
            secrets: vec![
                Mapping {
                    env: "NPM_CONFIG_TOKEN".into(),
                    secret: "NPM_TOKEN".into(),
                },
                Mapping::same("DEPLOY_KEY"),
            ],
        }],
    };
    let json: serde_json::Value =
        serde_json::from_str(&render_listing(&listing, Format::Json)).expect("json");
    assert_eq!(json["secrets"][0]["name"], "NPM_TOKEN");
    assert_eq!(json["secrets"][1]["permission"], "approval");
    assert_eq!(json["bundles"][0]["secrets"][0]["env"], "NPM_CONFIG_TOKEN");

    let table = render_listing(&listing, Format::Table);
    assert!(table.starts_with("SECRET"));
    assert!(table.contains("BUNDLE"));
    assert!(table.lines().any(|l| l.split_whitespace().eq([
        "deploy",
        "approval",
        "NPM_CONFIG_TOKEN",
        "NPM_TOKEN"
    ])));

    let tsv = render_listing(&listing, Format::Tsv);
    let lines: Vec<&str> = tsv.lines().collect();
    assert_eq!(lines[0], "kind\tname\tpermission\tvariable\tsecret");
    assert_eq!(lines[1], "secret\tNPM_TOKEN\talways\t-\t-");
    assert_eq!(
        lines[3],
        "bundle\tdeploy\tapproval\tNPM_CONFIG_TOKEN\tNPM_TOKEN"
    );
    assert_eq!(lines.len(), 5);
    assert!(render_listing(&listing, Format::None).is_empty());

    // No bundles: one table, no empty second one.
    let only = Listing {
        secrets: listing.secrets.clone(),
        bundles: Vec::new(),
    };
    assert!(!render_listing(&only, Format::Table).contains("BUNDLE"));
    assert_eq!(
        parse_output_only("secrets", &["-o".into(), "tsv".into()]),
        Ok(Some(Format::Tsv))
    );
    assert!(parse_output_only("secrets", &["NAME".into()]).is_err());
}
