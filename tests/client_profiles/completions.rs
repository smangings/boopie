use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::process::Command;

use super::{CANARY, Home, path};

#[test]
fn generation_is_offline_and_independent_of_private_inputs() {
    let home = Home::new();
    let socket = home.0.join("socket");
    let listener = UnixListener::bind(&socket).expect("socket");
    listener.set_nonblocking(true).expect("nonblocking");
    let private = home.file("session", CANARY);
    let env = [
        ("BOOPIE_SESSION", CANARY),
        ("BOOPIE_SESSION_FILE", path(&private)),
        ("BOOPIE_PROFILE", CANARY),
        ("BOOPIE_IDENTITY_FILE", path(&private)),
        ("BOOPIE_MACHINE_KEY_FILE", path(&private)),
        ("BOOPIE_PROXY_URL", CANARY),
        ("BOOPIE_ADMIN_SOCKET", path(&socket)),
        ("BOOPIE_SOCKET", path(&socket)),
    ];
    for shell in ["bash", "zsh", "fish"] {
        let args = ["completions", shell];
        let clean = Home::new().run(&args, &[]);
        home.config(&format!("invalid toml: {CANARY}"));
        let result = home.run(&args, &env);
        assert!(result.status.success() && result.stderr.is_empty());
        assert!(!result.stdout.is_empty());
        assert_eq!(result.stdout, clean.stdout);
        let script = String::from_utf8(result.stdout).expect("script");
        for word in [
            "completions",
            "--identity-file",
            "break-glass",
            "--require-coverage",
            "--enforce",
            "--bind-process",
            "--reason",
        ] {
            assert!(script.contains(word), "{shell}: missing {word}");
        }
    }
    assert_eq!(
        fs::read(private).expect("unchanged session"),
        CANARY.as_bytes()
    );
    assert_eq!(
        listener.accept().expect_err("no connections").kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn bad_arguments_are_not_echoed_and_never_emit_partial_scripts() {
    let invalid = OsStr::from_bytes(b"private-input-canary\xff");
    for args in [
        vec![],
        vec![OsStr::new(CANARY)],
        vec![invalid],
        vec![OsStr::new("bash"), invalid],
        vec![OsStr::new("--help")],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_boopie"))
            .env_clear()
            .arg("completions")
            .args(args)
            .output()
            .expect("boopie");
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"usage: boopie completions bash|zsh|fish\n");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn output_failure_is_reported_without_a_panic() {
    let out = Command::new(env!("CARGO_BIN_EXE_boopie"))
        .env_clear()
        .args(["completions", "bash"])
        .stdout(
            fs::File::options()
                .write(true)
                .open("/dev/full")
                .expect("full device"),
        )
        .output()
        .expect("boopie");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"boopie: cannot write completion script\n");
}

// Pass the words as data. Capture what zsh would hand to the line editor
// without requiring a TTY; fish provides its own noninteractive interface.
const BASH: &str = r#"
source ./script || exit 1
complete -p boopie >/dev/null || exit 1
COMP_WORDS=(boopie "$@" '')
COMP_CWORD=$((${#COMP_WORDS[@]}-1))
_boopie
printf '%s\n' "${COMPREPLY[@]}"
"#;
const ZSH: &str = r#"
compdef() { [[ $1 == _boopie && $2 == boopie ]]; }
compadd() { shift; printf '%s\n' "$@"; }
source ./script || exit 1
words=(boopie "$@" '')
CURRENT=$#words
_boopie
"#;
const FISH: &str = r#"
source ./script; or exit 1
complete -C "boopie $argv[1] "
"#;

#[test]
fn scripts_load_and_suggest_only_public_literals_in_context() {
    for (shell, options, probe) in [
        ("bash", &["--noprofile", "--norc"][..], BASH),
        ("zsh", &["-f"][..], ZSH),
        ("fish", &["--no-config"][..], FISH),
    ] {
        let home = Home::new();
        let generated = home.run(&["completions", shell], &[]);
        home.file(
            "script",
            std::str::from_utf8(&generated.stdout).expect("script"),
        );
        let stub = home.file("boopie", "#!/bin/sh\n: > callback\nexit 1\n");
        fs::set_permissions(stub, fs::Permissions::from_mode(0o700)).expect("executable");
        let mut paths = vec![home.0.clone()];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").expect("PATH"),
        ));
        let path = std::env::join_paths(paths).expect("PATH");
        let command = || {
            let mut cmd = Command::new(shell);
            cmd.env_clear()
                .env("PATH", &path)
                .env("HOME", &home.0)
                .current_dir(&home.0)
                .args(options);
            cmd
        };
        let syntax = match command().args(["-n", "script"]).output() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                assert!(
                    std::env::var_os("BOOPIE_TEST_REQUIRE_SHELLS").is_none(),
                    "missing required shell: {shell}"
                );
                eprintln!("skipping {shell}: not installed");
                continue;
            }
            result => result.expect("syntax check"),
        };
        assert!(syntax.status.success(), "{shell}: {syntax:?}");
        if shell == "bash" {
            let inline = r#"
source ./script || exit 1
COMP_WORDS=(boopie status --output = ''); COMP_CWORD=4
_boopie
[[ " ${COMPREPLY[*]} " == *' json '* ]] || exit 1
COMP_WORDS=(boopie request --output =); COMP_CWORD=3
_boopie
[[ " ${COMPREPLY[*]} " == *' json '* ]] || exit 1
COMP_WORDS=(boopie exec --attached = c); COMP_CWORD=4
_boopie
[[ ${#COMPREPLY[@]} == 0 ]] || exit 1
"#;
            let out = command()
                .args(["-c", inline])
                .output()
                .expect("split equals");
            assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        }
        for (line, expected, forbidden) in [
            ("", "completions admin run", "--secret"),
            ("--help", "", ""),
            ("--version", "", ""),
            ("completions", "bash fish zsh", "--profile"),
            ("completions bash", "", ""),
            ("--profile=admin", "check run", "admin update"),
            ("--profile admin secret", "read", "rotate --output"),
            (
                "--identity-file admin secret read",
                "--profile",
                "set --output",
            ),
            ("admin --socket secret secret", "rotate delete set", "read"),
            (
                "admin -o json approvals approve",
                "--remember --minutes",
                "--hours",
            ),
            ("admin sessions create --output", "table json tsv", "none"),
            (
                "admin grants set ID service",
                "always approval never",
                "--scope",
            ),
            (
                "config test --config check",
                "--require-coverage",
                "--socket",
            ),
            ("status -o", "table json tsv none", "--output"),
            ("exec --attached", "claude codex generic", "--shell"),
            (
                "run --secret NAME",
                "--secret --services --enforce --bind-process",
                "--attached",
            ),
            ("run --enforce", "--services", "--attached"),
            ("run --bind-process", "--services", "--attached"),
            (
                "request",
                "--service --tool --for --reason --output",
                "--services",
            ),
            (
                "request --service up --tool write --for 5m --reason test -o",
                "table json tsv none",
                "--for",
            ),
            ("request --reason", "", ""),
            ("request --for", "", ""),
            ("update --version", "", ""),
            ("state import backup", "--sha256 --dry-run", "--to"),
            ("run --secret", "", ""),
            ("--profile", "", ""),
            ("admin --socket", "", ""),
            ("run -- tool", "", ""),
            ("exec --", "", ""),
            ("--profile $(boopie) secret", "read", "rotate"),
            ("run --secret *", "--shell", "script"),
        ] {
            let mut cmd = command();
            cmd.args(["-c", probe]);
            if shell == "fish" {
                cmd.arg("--").arg(line);
            } else {
                cmd.arg(shell).args(line.split_whitespace());
            }
            let out = cmd.output().expect("load and complete");
            assert!(
                out.status.success() && out.stderr.is_empty(),
                "{shell} {line}: {out:?}"
            );
            let text = String::from_utf8(out.stdout).expect("candidates");
            let words: Vec<_> = text.split_whitespace().collect();
            assert_eq!(
                words.is_empty(),
                expected.is_empty(),
                "{shell} {line}: {words:?}"
            );
            for word in expected.split_whitespace() {
                assert!(
                    words.contains(&word),
                    "{shell} {line}: missing {word} in {words:?}"
                );
            }
            for word in forbidden.split_whitespace() {
                assert!(!words.contains(&word), "{shell} {line}: unexpected {word}");
            }
            assert!(!home.0.join("callback").exists(), "{shell} ran boopie");
        }
    }
}
