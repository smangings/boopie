use super::{CANARY, Home, path};
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

const URL: (&str, &str) = ("BOOPIE_PROXY_URL", "http://127.0.0.1:1");
const CA: &str = "BOOPIE_PROXY_CA_FILE";
const PEM: &str = include_str!("../fixtures/syslog-test-cert.pem");

#[test]
fn installs_only_public_settings_without_contacting_the_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let proxy = format!("http://{}", listener.local_addr().expect("address"));
    let token = "ab".repeat(32);
    let live = format!("http://boopie:{CANARY}@127.0.0.1:2");
    for (target, root) in [
        ("claude", ".claude/skills/boopie"),
        ("codex", ".agents/skills/boopie"),
        ("generic", ".config/boopie/attach"),
    ] {
        let home = Home::new();
        let ca = home.file("public '$(false).pem", PEM);
        let vars = [
            (URL.0, proxy.as_str()),
            (CA, path(&ca)),
            ("BOOPIE_SESSION", token.as_str()),
            ("BOOPIE_SESSION_FILE", CANARY),
            ("BOOPIE_PROFILE", CANARY),
            ("BOOPIE_MACHINE_KEY_FILE", CANARY),
            ("HTTPS_PROXY", live.as_str()),
            ("http_proxy", live.as_str()),
            ("BWS_ACCESS_TOKEN", CANARY),
        ];
        let preview = home.run(&["attach", target, "--dry-run"], &vars);
        assert!(preview.status.success() && preview.stderr.is_empty());
        assert_eq!(
            preview.stdout,
            format!("{target}: would install\n").as_bytes()
        );
        assert_eq!(fs::read_dir(&home.0).expect("home").count(), 1);
        let install = home.run(&["attach", target], &vars);
        assert!(install.status.success() && install.stderr.is_empty());
        let dir = home.0.join(root);
        assert_eq!(fs::metadata(&dir).expect("dir").mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(&dir).expect("files").count(), 2);
        let settings = dir.join("proxy.json");
        let skill = dir.join("SKILL.md");
        let snapshot = || {
            [&settings, &skill].map(|file| {
                let info = fs::metadata(file).expect("metadata");
                assert_eq!(info.mode() & 0o777, 0o600);
                let text = fs::read_to_string(file).expect("artifact");
                assert!(!text.contains(&token) && !text.contains(CANARY));
                (info.ino(), text)
            })
        };
        let files = snapshot();
        let json: serde_json::Value = serde_json::from_str(&files[0].1).expect("json");
        assert_eq!(
            json,
            serde_json::json!({"BOOPIE_PROXY_URL":proxy,"BOOPIE_PROXY_CA_FILE":ca})
        );
        let instructions = &files[1].1;
        assert!(instructions.contains("boopie services") && instructions.contains("boopie check"));
        assert!(instructions.contains(&format!("boopie exec --attached {target} --")));
        assert!(!instructions.contains("$(false)") && !instructions.contains(&proxy));
        let repeat = home.run(&["attach", target], &vars);
        assert!(repeat.status.success());
        assert_eq!(repeat.stdout, format!("{target}: unchanged\n").as_bytes());
        assert_eq!(snapshot(), files);
    }
    assert_eq!(
        listener.accept().expect_err("no requests").kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn rejects_bad_inputs_without_writing_or_echoing_them() {
    let home = Home::new();
    let bad = home.file(CANARY, CANARY);
    let private = home.file(
        "private",
        &format!("{PEM}\n-----BEGIN PRIVATE KEY-----\n{CANARY}"),
    );
    let token = "ab".repeat(32);
    for args in [
        &["attach"][..],
        &["attach", CANARY],
        &["attach", "generic", CANARY],
        &["attach", "generic", "--dry-run", CANARY],
    ] {
        assert_eq!(home.run(args, &[URL]).status.code(), Some(2));
    }
    for args in [
        &["attach", "generic"][..],
        &["attach", "generic", "--dry-run"],
    ] {
        for url in [
            format!("http://boopie:{CANARY}@127.0.0.1:1"),
            format!("http://127.0.0.1:1/{CANARY}"),
            format!("http://127.0.0.1:1?{CANARY}"),
            format!("http://{token}:1"),
            format!("http://127.0.0.1:1\n{CANARY}"),
        ] {
            assert!(!home.run(args, &[(URL.0, &url)]).status.success());
        }
        for ca in [CANARY, path(&bad), path(&private), ""] {
            assert!(!home.run(args, &[URL, (CA, ca)]).status.success());
        }
        assert!(!home.run(args, &[]).status.success());
    }
    assert!(!home.0.join(".config").exists());
}

#[test]
fn conflicts_and_links_are_refused_before_publishing_either_file() {
    let home = Home::new();
    let outside = Home::new();
    let args = ["attach", "codex"];
    let root = home.0.join(".agents");
    symlink(&outside.0, &root).expect("directory link");
    assert!(!home.run(&args, &[URL]).status.success());
    assert_eq!(fs::read_dir(&outside.0).expect("outside").count(), 0);
    fs::remove_file(root).expect("remove link");
    let skill = home.file(".agents/skills/boopie/SKILL.md", CANARY);
    let dir = skill.parent().expect("parent");
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("private");
    let settings = dir.join("proxy.json");
    for cmd in [&args[..], &["attach", "codex", "--dry-run"]] {
        assert!(!home.run(cmd, &[URL]).status.success());
        assert!(!settings.exists());
        assert!(fs::read_to_string(&skill).expect("kept") == CANARY);
    }
    fs::remove_file(&skill).expect("remove skill");
    let file = outside.file("keep", CANARY);
    symlink(&file, &settings).expect("link");
    assert!(!home.run(&args, &[URL]).status.success());
    fs::remove_file(&settings).expect("remove link");
    fs::hard_link(&file, &settings).expect("hard link");
    assert!(!home.run(&args, &[URL]).status.success());
    assert!(fs::read_to_string(file).expect("kept") == CANARY);
    assert!(!skill.exists());
}

#[test]
fn attached_exec_pins_the_runtime_pair_and_rejects_live_adapters() {
    let home = Home::new();
    assert!(home.run(&["attach", "claude"], &[URL]).status.success());
    let file = ".claude/skills/boopie/proxy.json";
    let token = "cd".repeat(32);
    let session = ("BOOPIE_SESSION", token.as_str());
    let exec = [
        "exec",
        "--attached",
        "claude",
        "--",
        "/bin/sh",
        "-c",
        r#"test "$HTTP_PROXY" = "$BOOPIE_PROXY_URL" && test "$http_proxy" = "$HTTP_PROXY" && test -z "${HTTPS_PROXY+x}${NO_PROXY+x}${no_proxy+x}" && exit 9"#,
    ];
    assert_eq!(
        home.run(&exec, &[URL, session, ("NO_PROXY", "*")])
            .status
            .code(),
        Some(9)
    );
    for args in [
        &["exec", "--attached", CANARY, "--", "false"][..],
        &[
            "exec",
            "--attached",
            "claude",
            "--attached",
            "generic",
            "--",
            "false",
        ],
        &["run", "--attached", "claude", "--", "false"],
    ] {
        assert_eq!(home.run(args, &[URL, session]).status.code(), Some(2));
    }
    let inline = format!("--attached={CANARY}");
    assert_eq!(
        home.run(&["exec", &inline, "--", "false"], &[URL, session])
            .status
            .code(),
        Some(2)
    );
    let live = format!("http://boopie:{CANARY}@127.0.0.1:2");
    for vars in [
        vec![URL],
        vec![session],
        vec![(URL.0, "http://127.0.0.1:2"), session],
        vec![URL, session, (CA, CANARY)],
        vec![URL, session, ("https_proxy", &live)],
        vec![URL, session, ("HTTP_PROXY", &live)],
        vec![URL, session, ("all_proxy", &live)],
    ] {
        assert_eq!(home.run(&exec, &vars).status.code(), Some(2));
    }
    home.file(
        file,
        &format!(
            r#"{{"BOOPIE_PROXY_URL":"{}","BOOPIE_SESSION":"{CANARY}"}}"#,
            URL.1
        ),
    );
    assert_eq!(home.run(&exec, &[URL, session]).status.code(), Some(2));
    assert!(!home.run(&["attach", "claude"], &[URL]).status.success());
}

#[test]
fn profile_session_stays_bound_and_the_public_ca_is_rechecked() {
    let home = Home::new();
    let session = home.file("session", &"ab".repeat(32));
    let ca = home.file("public.pem", PEM);
    home.config(&format!(
        "default_profile = 'local'\n[profiles.local]\nproxy_url = '{}'\nsession_file = '{}'",
        URL.1,
        path(&session)
    ));
    let args = ["attach", "generic"];
    assert!(home.run(&args, &[URL, (CA, path(&ca))]).status.success());
    let exec = ["exec", "--attached", "generic", "--", "/bin/true"];
    assert!(home.run(&exec, &[]).status.success());
    assert_eq!(
        home.run(&exec, &[("BOOPIE_SESSION_FILE", path(&session))])
            .status
            .code(),
        Some(2)
    );
    home.file("public.pem", CANARY);
    assert_eq!(home.run(&exec, &[]).status.code(), Some(2));
}
