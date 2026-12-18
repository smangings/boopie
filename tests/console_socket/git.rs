//! Actual Git subprocesses: transport checks must run inside Git's selected
//! repository, not the directory where the caller launched boopie.
use super::*;
use std::net::SocketAddr;
use tokio::net::TcpListener;

fn client(lab: &Lab, addr: SocketAddr, token: &str) -> Command {
    let mut cmd = boopie(&["run", "--git-host", "api.example.com"], &[]);
    cmd.current_dir(&lab.dir)
        .env("HOME", &lab.dir)
        .env("BOOPIE_PROXY_URL", format!("http://{addr}"))
        .env("BOOPIE_SESSION", token)
        .env("BOOPIE_PROXY_CA_FILE", lab.dir.join("state/proxy-ca.pem"))
        .env("GIT_EXEC_PATH", lab.dir.join("untrusted"));
    cmd
}

fn private(out: &Output, token: &str) {
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(
            !text.contains(CREDENTIAL) && !text.contains(token) && !text.contains("http://boopie:")
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_preflight_precedes_secret_release_and_nested_runs_require_clean_env() {
    let lab = lab("git-nested");
    let (addr, token) = denied_https(&lab).await;
    let relay = TcpListener::bind("127.0.0.1:0").await.expect("relay");
    let url = format!("wss://{}/", relay.local_addr().expect("addr"));
    let contacted = tokio::spawn(async move {
        drop(relay.accept().await);
    });
    let identity = lab.dir.join("identity");
    let pairing = format!(
        "{}_{}",
        ap_client::Psk::generate().to_hex(),
        "ab".repeat(32)
    );
    write_private(&identity, &pairing);
    let invalid = lab.dir.join("invalid.pem");
    write_private(&invalid, CREDENTIAL);
    for key in [
        "GIT_CONFIG_COUNT",
        "BOOPIE_PROXY_CA_FILE",
        "invalid",
        "BOOPIE_PROXY_URL",
        "BOOPIE_SESSION",
        "neither",
        "PATH",
    ] {
        let mut cmd = client(&lab, addr, &token);
        match key {
            "GIT_CONFIG_COUNT" => cmd.env(key, CREDENTIAL),
            "invalid" => cmd.env("BOOPIE_PROXY_CA_FILE", &invalid),
            "neither" => cmd
                .env_remove("BOOPIE_PROXY_URL")
                .env_remove("BOOPIE_SESSION"),
            "PATH" => cmd.env(key, lab.dir.join("missing")),
            _ => cmd.env_remove(key),
        };
        let out = cmd
            .env("BOOPIE_IDENTITY_FILE", &identity)
            .env("BOOPIE_RELAY_URL", &url)
            .args(["--secret", "KEY", "--", "false"])
            .output()
            .expect("preflight");
        private(&out, &token);
        assert!(!String::from_utf8_lossy(&out.stderr).contains(&pairing));
        assert_eq!(out.status.code(), Some(2), "{key}");
        assert!(!contacted.is_finished());
    }
    contacted.abort();
    for clean in [false, true] {
        let mut cmd = client(&lab, addr, &token);
        cmd.args([
            "--",
            env!("CARGO_BIN_EXE_boopie"),
            "exec",
            "--git-host",
            "api.example.com",
        ]);
        if clean {
            cmd.arg("--no-inherit-env");
        }
        let out = cmd
            .args([
                "--",
                "git",
                "ls-remote",
                "--get-url",
                "git@api.example.com:org/repo",
            ])
            .output()
            .expect("nested");
        private(&out, &token);
        if clean {
            assert!(out.status.success());
            assert_eq!(out.stdout, b"https://api.example.com/org/repo\n");
        } else {
            assert_eq!(out.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&out.stderr).contains("--no-inherit-env"));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_support_commands_work_beside_the_guard_in_both_environments() {
    let lab = lab("git-support");
    let (addr, token) = denied_https(&lab).await;
    for clean in [false, true] {
        let mut cmd = client(&lab, addr, &token);
        if clean {
            cmd.arg("--no-inherit-env");
        }
        let script = r#"set -eu
            git init -q repo
            git -C repo submodule status
            git -C repo mergetool --tool-help >/dev/null
            test "$(git -C repo remote-https)" = 'boopie Git HTTPS guard'
            test "$GIT_ALLOW_PROTOCOL" = https
            for name in git-remote-http git-remote-ftp git-remote-ftps git-http-fetch git-http-push; do
                test ! -L "$GIT_EXEC_PATH/$name"
            done
            printf %s "$GIT_EXEC_PATH""#;
        let out = cmd.args(["--", "sh", "-c", script]).output().expect("Git");
        private(&out, &token);
        assert!(out.status.success());
        let guard = PathBuf::from(String::from_utf8(out.stdout).expect("path"));
        assert!(guard.is_absolute() && !guard.exists());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_transport_refuses_overrides_in_the_actual_repository_before_network_io() {
    let lab = lab("git-transport");
    let (addr, token) = denied_https(&lab).await;
    let direct = TcpListener::bind("127.0.0.1:0").await.expect("direct");
    let endpoint = direct.local_addr().expect("address");
    let contacted = tokio::spawn(async move {
        drop(direct.accept().await);
    });
    let repo = lab.dir.join("repo");
    assert!(
        Command::new("git")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").expect("PATH"))
            .args(["init", "-q"])
            .arg(&repo)
            .status()
            .expect("init")
            .success()
    );
    let config = repo.join(".git/config");
    let base = format!(
        "[core]\nrepositoryformatversion=1\n[extensions]\nworktreeConfig=true\n[remote \"origin\"]\nurl=https://{endpoint}/org/repo.git\n"
    );
    write_private(
        &repo.join(".git/extra"),
        &format!("[http \"https://{endpoint}/org/\"]\nproxy=\n"),
    );
    for clean in [false, true] {
        let git = |mode: &str| {
            let mut cmd = client(&lab, addr, &token);
            if clean {
                cmd.arg("--no-inherit-env");
            }
            cmd.args(["--", "git", "-C", "repo"]);
            if mode == "command" {
                cmd.args(["-c", "http.sslVerify=false"]);
            } else if mode == "gh helpers" {
                // gh may pass a URL-scoped reset and a shell credential
                // helper. Never whitelist the pair based on names alone.
                let key = format!("credential.https://{endpoint}.helper");
                cmd.arg("-c")
                    .arg(format!("{key}="))
                    .arg("-c")
                    .arg(format!("{key}=!gh auth git-credential"));
            }
            cmd
        };
        for (case, extra) in [
            (
                "path proxy",
                format!("[http \"https://{endpoint}/org/\"]\nproxy=\n"),
            ),
            (
                "path TLS",
                format!("[http \"https://{endpoint}/org/\"]\nsslVerify=false\n"),
            ),
            ("included", "[include]\npath=extra\n".into()),
            (
                "remote",
                format!("[remote \"origin\"]\nproxy=http://{endpoint}\n"),
            ),
            (
                "rewrite",
                format!("[url \"https://{CREDENTIAL}@example.com/\"]\ninsteadOf=unused:\n"),
            ),
            ("worktree", String::new()),
            ("command", String::new()),
            ("gh helpers", String::new()),
        ] {
            write_private(&config, &format!("{base}{extra}"));
            write_private(
                &repo.join(".git/config.worktree"),
                if case == "worktree" {
                    "[http]\nproxy="
                } else {
                    ""
                },
            );
            let out = git(case)
                .args(["ls-remote", "origin"])
                .output()
                .expect("Git");
            private(&out, &token);
            for stream in [&out.stdout, &out.stderr] {
                assert!(!String::from_utf8_lossy(stream).contains("git-credential"));
            }
            assert!(!out.status.success());
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("Git HTTPS transport refused"),
                "{case}"
            );
            assert!(!contacted.is_finished());
        }
        let out = git("clone")
            .args([
                "clone",
                "-c",
                "http.proxy=",
                &format!("https://{endpoint}/org/repo.git"),
                "copy",
            ])
            .output()
            .expect("clone");
        private(&out, &token);
        assert!(String::from_utf8_lossy(&out.stderr).contains("Git HTTPS transport refused"));
        assert!(!contacted.is_finished());
        write_private(
            &config,
            "[remote \"origin\"]\nurl=git@api.example.com:org/repo.git\n",
        );
        let out = git("clean")
            .args(["fetch", "origin"])
            .output()
            .expect("fetch");
        private(&out, &token);
        assert!(String::from_utf8_lossy(&out.stderr).contains("403"));
    }
    let audit = std::fs::read_to_string(lab.dir.join("state/audit.log")).expect("audit");
    assert!(audit.contains("proxy_deny") && audit.contains("/org/repo.git/info/refs"));
    assert!(!audit.contains(CREDENTIAL) && !audit.contains(token.as_str()));
    assert!(!contacted.is_finished());
    contacted.abort();
}
