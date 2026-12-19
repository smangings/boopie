//! Exercise client-only configuration in isolated processes, never changing
//! the test runner's HOME, session or identity.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "client_profiles/attach.rs"]
mod attach;
#[path = "client_profiles/completions.rs"]
mod completions;

const CANARY: &str = "private-input-canary";

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let root = std::env::temp_dir()
            .canonicalize()
            .expect("temp directory")
            .join(aac_broker::util::random_hex(16));
        fs::create_dir(&root).expect("home");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod");
        Self(root)
    }

    fn file(&self, name: &str, value: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .expect("open");
        file.write_all(value.as_bytes()).expect("write");
        path
    }

    fn config(&self, text: &str) -> PathBuf {
        let file = self.file(".config/boopie/config.toml", text);
        fs::set_permissions(
            file.parent().expect("config dir"),
            fs::Permissions::from_mode(0o700),
        )
        .expect("private config dir");
        file
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_boopie"))
            .env_clear()
            .env("HOME", &self.0)
            .envs(env.iter().copied())
            .current_dir(&self.0)
            .args(args)
            .output()
            .expect("boopie");
        for stream in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(stream);
            for value in [CANARY, &"ab".repeat(32), &"cd".repeat(32)] {
                assert!(!text.contains(value), "private input in output");
            }
        }
        out
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn path(file: &Path) -> &str {
    file.to_str().expect("path")
}

#[test]
fn default_selection_overrides_and_literal_child_arguments() {
    let home = Home::new();
    let session = home.file("session", &"ab".repeat(32));
    let other = home.file("other", &"cd".repeat(32));
    let entry = format!(
        "[profiles.one]\nproxy_url = 'http://127.0.0.1:1'\nsession_file = '{}'",
        path(&session)
    );
    // No implicit first entry, and no discovery in the working directory.
    home.file("config.toml", &format!("default_profile = 'one'\n{entry}"));
    let args = [
        "exec",
        "--",
        "/bin/sh",
        "-c",
        r#"
        test "$BOOPIE_PROXY_URL" = "$HTTP_PROXY" &&
        test -z "$BOOPIE_IDENTITY_FILE$BOOPIE_SESSION_FILE" &&
        test "$1" = --profile && test "$2" = --identity-file &&
        printf '%s' "$HTTP_PROXY" &&
        case "$BOOPIE_SESSION" in ab*) exit 0;; cd*) exit 7;; *) exit 8;; esac
    "#,
        "sh",
        "--profile",
        "--identity-file",
    ];
    assert!(!home.run(&args, &[]).status.success());
    home.config(&entry);
    assert!(!home.run(&args, &[]).status.success());
    home.config(&format!("default_profile = 'one'\n{entry}"));
    let default = home.run(&args, &[]);
    assert!(default.status.success());
    assert_eq!(default.stdout, b"http://127.0.0.1:1");
    let token = "cd".repeat(32);
    let proxy = ("BOOPIE_PROXY_URL", "http://127.0.0.1:2");
    let session_env = ("BOOPIE_SESSION", token.as_str());
    let overridden = home.run(&args, &[proxy, session_env]);
    assert_eq!(overridden.status.code(), Some(7));
    assert_eq!(overridden.stdout, b"http://127.0.0.1:2");
    let unbound = home.run(&args, &[session_env]);
    assert_eq!(unbound.status.code(), Some(2));
    assert!(unbound.stdout.is_empty());
    let file_wins = home.run(
        &args,
        &[proxy, session_env, ("BOOPIE_SESSION_FILE", path(&session))],
    );
    assert!(file_wins.status.success());
    assert_eq!(file_wins.stdout, b"http://127.0.0.1:2");
    let file = home.run(&args, &[("BOOPIE_SESSION_FILE", path(&other))]);
    assert_eq!(file.status.code(), Some(2));
    assert!(file.stdout.is_empty());
    let error = String::from_utf8_lossy(&file.stderr);
    assert!(error.contains("BOOPIE_PROXY_URL") && error.contains("BOOPIE_SESSION_FILE"));
    assert!(!error.contains(path(&other)));
    assert!(
        !home
            .run(&args, &[("BOOPIE_PROFILE", CANARY)])
            .status
            .success()
    );
    assert!(!home.run(&args, &[proxy]).status.success());
    fs::set_permissions(&session, fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(!home.run(&args, &[]).status.success());
}

#[test]
fn git_mode_is_opt_in_and_never_falls_back_to_running_unproxied() {
    let home = Home::new();
    let token = "ab".repeat(32);
    let proxy = ("BOOPIE_PROXY_URL", "http://127.0.0.1:1");
    let session = ("BOOPIE_SESSION", token.as_str());
    let ca = ("BOOPIE_PROXY_CA_FILE", CANARY);
    let args = [
        "exec",
        "--git-host",
        "example.com",
        "--",
        "sh",
        "-c",
        "exit 99",
    ];
    for env in [&[proxy, session][..], &[proxy, ca], &[proxy, session, ca]] {
        assert_eq!(home.run(&args, env).status.code(), Some(2));
    }
    let plain = home.run(
        &[
            "run",
            "--",
            "sh",
            "-c",
            r#"test "$GH_TOKEN" = private-input-canary && test -z "${GIT_CONFIG_COUNT+x}""#,
        ],
        &[proxy, session, ("GH_TOKEN", CANARY)],
    );
    assert!(plain.status.success());
}

#[test]
fn relay_only_commands_choose_the_identity_without_reading_a_session() {
    let home = Home::new();
    let malformed = home.file("malformed", CANARY);
    let missing = home.0.join(CANARY);
    home.config(&format!("default_profile = 'one'\n[profiles.one]\nrelay_url = 'wss://127.0.0.1/'\nidentity_file = '{}'", path(&malformed)));
    let identity_env = ("BOOPIE_IDENTITY_FILE", path(&missing));
    for args in [
        &["secrets"][..],
        &["run", "--secret", "KEY", "--", "false"],
        &["run", "--bundle", "keys", "--", "false"],
    ] {
        let from_profile = home.run(args, &[]);
        assert!(String::from_utf8_lossy(&from_profile.stderr).contains("not a pairing token"));
        let from_env = home.run(args, &[identity_env]);
        assert!(String::from_utf8_lossy(&from_env.stderr).contains("missing"));
        let mut explicit = vec!["--profile=one", "--identity-file", path(&malformed)];
        explicit.extend_from_slice(args);
        let from_flag = home.run(&explicit, &[identity_env, ("BOOPIE_PROFILE", CANARY)]);
        assert!(String::from_utf8_lossy(&from_flag.stderr).contains("not a pairing token"));
    }
    let unused = home.run(&["secrets"], &[("BOOPIE_SESSION_FILE", CANARY)]);
    assert!(String::from_utf8_lossy(&unused.stderr).contains("not a pairing token"));
    let url = format!("wss://127.0.0.1/?token={CANARY}");
    let rejected = home.run(&["secrets"], &[("BOOPIE_RELAY_URL", &url)]);
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("BOOPIE_RELAY_URL"));
}

#[test]
fn invalid_input_never_appears_in_diagnostics_or_status() {
    let home = Home::new();
    for bad in [
        format!("token = '{CANARY}'"),
        format!("[profiles.one]\nsession = '{CANARY}'"),
        format!("[profiles.one]\nidentity_file = '{CANARY}'"),
        format!("[profiles.one]\nsession_file = '/private/../{CANARY}'"),
        format!("[profiles.one]\nproxy_url = 'http://{CANARY}@127.0.0.1:1'"),
        format!("[profiles.one]\nrelay_url = 'wss://127.0.0.1/{CANARY}'"),
        format!("[profiles.one]\nrelay_url = 'wss://127.0.0.1/#{CANARY}'"),
        format!("[profiles.one]\nrelay_url = 'wss://{CANARY}@127.0.0.1/'"),
        format!("[profiles.one]\nidentity_file = '{CANARY}"),
        format!("default_profile = '{CANARY}'"),
    ] {
        home.config(&bad);
        let out = home.run(&["status"], &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
    for args in [
        &["status", "--help"][..],
        &["run", "--help"],
        &["admin", "--help"],
        &["config", "--help"],
        &["--version"],
    ] {
        assert!(home.run(args, &[]).status.success());
    }
    home.config("");
    for args in [
        &["--profile", CANARY, "status"][..],
        &["--profile", "one", "exec", "--profile=two"],
        &["secrets", "--identity-file", CANARY],
        &["status", "--profile"],
        &["exec", "--identity-file", "--", "true"],
    ] {
        assert!(!home.run(args, &[]).status.success());
    }
    for url in [
        format!("http://{CANARY}@127.0.0.1:1"),
        format!("http://127.0.0.1:1?{CANARY}"),
        format!("http://127.0.0.1\r\n{CANARY}:1"),
    ] {
        let out = home.run(&["status"], &[("BOOPIE_PROXY_URL", &url)]);
        assert!(!out.status.success());
    }
}

#[test]
fn only_home_may_resolve_symlinks_and_unavailable_home_never_means_cwd() {
    let cwd = Home::new();
    cwd.config("[profiles.cwd]");
    let home = Home::new();
    let link = cwd.0.join("linked-home");
    symlink(&home.0, &link).expect("link home");
    let token = "ab".repeat(32);
    let args = ["exec", "--", "/bin/true"];
    let missing = cwd.0.join("missing");
    for value in [path(&link), path(&missing), "", "."] {
        let env = [
            ("HOME", value),
            ("BOOPIE_PROXY_URL", "http://127.0.0.1:1"),
            ("BOOPIE_SESSION", token.as_str()),
        ];
        assert!(cwd.run(&args, &env).status.success());
        let selected = cwd.run(&["exec", "--profile", "cwd", "--", "/bin/true"], &env);
        assert_eq!(selected.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&selected.stderr).contains("unknown client profile"));
    }

    let session = home.file("session", &token);
    home.config(&format!("default_profile = 'test'\n[profiles.test]\nproxy_url = 'http://127.0.0.1:1'\nsession_file = '{}'", path(&session)));
    let linked_home = [("HOME", path(&link))];
    assert!(cwd.run(&args, &linked_home).status.success());
    let via_link = link.join("session");
    let out = cwd.run(
        &args,
        &[
            linked_home[0],
            ("BOOPIE_PROXY_URL", "http://127.0.0.1:1"),
            ("BOOPIE_SESSION_FILE", path(&via_link)),
        ],
    );
    assert!(
        !out.status.success(),
        "credential lookup followed a symlink"
    );

    let dir = home.0.join(".config/boopie");
    fs::rename(&dir, home.0.join("moved")).expect("move config directory");
    symlink("../moved", dir).expect("link config directory");
    let out = cwd.run(&args, &linked_home);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("client config"));
}

#[test]
fn missing_is_optional_but_unsafe_is_fatal_even_with_environment_settings() {
    let home = Home::new();
    let session = "ab".repeat(32);
    let env = [
        ("BOOPIE_PROXY_URL", "http://127.0.0.1:1"),
        ("BOOPIE_SESSION", session.as_str()),
    ];
    let args = ["exec", "--", "/bin/true"];
    assert!(home.run(&args, &env).status.success());
    assert!(
        !home
            .run(&args, &[("BOOPIE_PROFILE", "missing")])
            .status
            .success()
    );
    let path = home.config(&" ".repeat(65537));
    assert!(!home.run(&args, &env).status.success());
    home.config("");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(!home.run(&args, &env).status.success());
    fs::remove_file(&path).expect("unlink");
    assert!(home.run(&args, &env).status.success());
    home.config("");
    let dir = path.parent().expect("config directory");
    fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).expect("chmod");
    let exposed = home.run(&args, &env);
    assert_eq!(exposed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&exposed.stderr).contains("client config"));
    fs::remove_file(&path).expect("unlink");
    assert!(home.run(&args, &env).status.success());
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    let target = home.file("target", "");
    fs::hard_link(&target, &path).expect("link");
    assert!(!home.run(&args, &env).status.success());
    fs::remove_file(&path).expect("unlink");
    symlink(&target, &path).expect("symlink");
    assert!(!home.run(&args, &env).status.success());
    fs::remove_dir_all(home.0.join(".config")).expect("remove dir");
    symlink("missing", home.0.join(".config")).expect("symlink");
    let out = home.run(&args, &env);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("client config"));
}
