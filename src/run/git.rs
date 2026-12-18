//! Child-only Git and gh defaults. The HTTPS adapter owns proxy auth; the
//! console, not a URL rewrite or credential helper, owns service auth.

use std::path::Path;
use std::process::Command;

use super::ChildEnv;

const ALTERNATE_TOKENS: [&str; 3] = [
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
];

pub(super) fn check_target(name: &str) -> Result<(), &'static str> {
    if name.starts_with("GIT_") || name.starts_with("GH_") || ALTERNATE_TOKENS.contains(&name) {
        return Err("Git and gh variables are reserved targets with --git-host");
    }
    Ok(())
}

pub(super) fn prepare(
    cmd: &mut Command,
    env: &ChildEnv,
    host: &str,
    ca: &Path,
) -> Result<(), &'static str> {
    // The broker chooses bundle targets. Never silently overwrite a grant.
    for (name, _) in &env.secrets {
        check_target(name)?;
    }
    if env.inherit_env {
        for (key, _) in std::env::vars_os() {
            let bytes = key.as_encoded_bytes();
            if bytes == b"GIT_CONFIG" || bytes.starts_with(b"GIT_CONFIG_") {
                return Err(
                    "--git-host conflicts with inherited Git configuration; unset it or use --no-inherit-env",
                );
            }
            // Git's curl trace can print the authenticated proxy URL.
            if bytes.starts_with(b"GIT_TRACE") {
                cmd.env_remove(key);
            }
        }
    }
    for key in ALTERNATE_TOKENS {
        cmd.env_remove(key);
    }
    cmd.env("GH_TOKEN", "boopie-placeholder")
        .env("GH_PROMPT_DISABLED", "1")
        .env_remove("GH_DEBUG")
        .env_remove("GIT_CURL_VERBOSE")
        .env_remove("GIT_SSL_NO_VERIFY")
        .env("GIT_SSL_CAINFO", ca)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        // Don't mix in global rewrites, proxies or credential helpers.
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");

    let rewrite = format!("url.https://{host}/.insteadOf");
    let entries = [
        (rewrite.as_str(), format!("git@{host}:")),
        (rewrite.as_str(), format!("ssh://git@{host}/")),
        ("credential.helper", String::new()),
        ("http.sslVerify", "true".into()),
        ("http.extraHeader", String::new()),
    ];
    cmd.env("GIT_CONFIG_COUNT", entries.len().to_string());
    for (index, (key, value)) in entries.into_iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{index}"), key)
            .env(format!("GIT_CONFIG_VALUE_{index}"), value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run::parse_run_args;
    use zeroize::Zeroizing;

    #[test]
    fn only_one_exact_connect_name_is_accepted() {
        for host in [
            "",
            "*",
            "*.example.com",
            "Example.com",
            "example.com.",
            "a..b",
            "example.com:443",
            "127.0.0.1",
            "127.1",
            "0x7f000001",
            "[::1]",
            "https://example.com",
            "private@host",
            "example.com/",
            "example.com?private",
            "example.com\nprivate",
        ] {
            let args = ["--git-host", host, "--", "cmd"].map(Into::into);
            let error = parse_run_args(&args, false).expect_err("invalid host");
            assert!(!error.contains("private"));
        }
        let twice = [
            "--git-host",
            "example.com",
            "--git-host",
            "example.com",
            "--",
            "cmd",
        ]
        .map(Into::into);
        assert!(parse_run_args(&twice, true).is_err());
    }

    #[test]
    fn mapped_and_bundle_targets_cannot_override_child_settings() {
        for key in [
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "GITHUB_ENTERPRISE_TOKEN",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_SSL_NO_VERIFY",
            "GIT_TRACE_CURL",
            "GIT_ASKPASS",
        ] {
            let spec = format!("{key}=SECRET");
            let args =
                ["--secret", &spec, "--git-host", "example.com", "--", "cmd"].map(Into::into);
            assert!(parse_run_args(&args, true).is_err());
            let env = ChildEnv {
                profile: None,
                proxy: None,
                session: None,
                inherit_env: false,
                secrets: vec![(key.into(), Zeroizing::new("private-value".into()))],
            };
            let err = prepare(
                &mut Command::new("cmd"),
                &env,
                "example.com",
                Path::new("/ca"),
            )
            .expect_err("bundle conflict");
            assert!(!err.contains("private-value"));
        }
        let args = [
            "--git-host",
            "example.com",
            "--secret",
            "OTHER=GH_TOKEN",
            "--",
            "cmd",
        ]
        .map(Into::into);
        assert!(parse_run_args(&args, true).is_ok());
    }
}
