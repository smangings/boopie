//! Select implementations without opening credentials. Only the listed
//! implementations are started and only their settings and files are read.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::destinations::{Email, Gotify, Matrix, Pushover, Signal, Webhook};
use super::{Deliver, Ntfy, Slack};
use crate::config::{check_ntfy_server, check_ntfy_topic};
use crate::secrets::{NTFY_TOKEN_FILE, SLACK_WEBHOOK_FILE};

/// The variable names one binary reads.
#[derive(Clone, Copy, Debug)]
pub struct Vars {
    pub list: &'static str,
    pub ntfy_url: &'static str,
    pub ntfy_topic: &'static str,
    pub slack_mention: &'static str,
}

impl Vars {
    pub const BROKER: Vars = Vars {
        list: crate::config::NOTIFIERS_VAR,
        ntfy_url: crate::config::NTFY_URL_VAR,
        ntfy_topic: crate::config::NTFY_TOPIC_VAR,
        slack_mention: crate::config::SLACK_MENTION_VAR,
    };
    pub const CONSOLE: Vars = Vars {
        list: "BOOPIE_NOTIFIERS",
        ntfy_url: "BOOPIE_NTFY_URL",
        ntfy_topic: "BOOPIE_NTFY_TOPIC",
        slack_mention: "BOOPIE_SLACK_MENTION",
    };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlackOptions {
    /// Add `@here` to high-priority pushes. Off unless asked for.
    pub here_on_high: bool,
}

/// The notifiers to start. No credential is held here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotifierSettings {
    /// The full ntfy topic URL, `<server>/<topic>`, when ntfy is on.
    pub ntfy: Option<String>,
    pub slack: Option<SlackOptions>,
    destinations: Vec<&'static str>,
}

const DESTINATIONS: &[&str] = &["gotify", "pushover", "matrix", "signal", "email", "webhook"];

impl NotifierSettings {
    /// Reads `vars` through `get` (`std::env::var` in the binaries). With no
    /// list, `ntfy_by_default` (the broker) means ntfy; otherwise ntfy is on
    /// only when its URL or topic is set.
    pub fn from_lookup(
        vars: &Vars,
        ntfy_by_default: bool,
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let set = |name: &str| get(name).filter(|v| !v.is_empty());
        let mut names = Vec::new();
        if let Some(list) = set(vars.list) {
            for name in list.split(',').map(str::trim) {
                let name = match name {
                    "ntfy" => "ntfy",
                    "slack" => "slack",
                    "" => return Err(format!("{}: has an empty entry", vars.list)),
                    _ => DESTINATIONS
                        .iter()
                        .copied()
                        .find(|&n| n == name)
                        .ok_or_else(|| format!("{}: unknown notifier", vars.list))?,
                };
                if names.contains(&name) {
                    return Err(format!("{}: {name} is listed twice", vars.list));
                }
                names.push(name);
            }
        } else if ntfy_by_default || set(vars.ntfy_url).is_some() || set(vars.ntfy_topic).is_some()
        {
            names.push("ntfy");
        }
        let required = |name: &str| set(name).ok_or_else(|| format!("{name} is not set"));
        let ntfy = if names.contains(&"ntfy") {
            let server = required(vars.ntfy_url)?;
            check_ntfy_server(&server).map_err(|e| format!("{}: {e}", vars.ntfy_url))?;
            let topic = required(vars.ntfy_topic)?;
            check_ntfy_topic(&topic).map_err(|e| format!("{}: {e}", vars.ntfy_topic))?;
            Some(format!("{server}/{topic}"))
        } else {
            None
        };
        let slack = if names.contains(&"slack") {
            let here_on_high = match set(vars.slack_mention).as_deref() {
                None => false,
                Some("here") => true,
                Some(_) => return Err(format!("{}: must be here, or unset", vars.slack_mention)),
            };
            Some(SlackOptions { here_on_high })
        } else {
            None
        };
        names.retain(|n| DESTINATIONS.contains(n));
        Ok(Self {
            ntfy,
            slack,
            destinations: names,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.ntfy.is_none() && self.slack.is_none() && self.destinations.is_empty()
    }

    /// The implementations that will start, in the order pushes go out.
    pub fn names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.ntfy.is_some() {
            out.push("ntfy");
        }
        if self.slack.is_some() {
            out.push("slack");
        }
        out.extend_from_slice(&self.destinations);
        out
    }

    /// Each binary supplies its credential reader. File names come only
    /// from the allowlist, never from arbitrary environment text.
    pub fn build(
        &self,
        read: impl Fn(&str) -> Result<Zeroizing<String>, String>,
    ) -> Result<Vec<Arc<dyn Deliver>>, String> {
        let mut out: Vec<Arc<dyn Deliver>> = Vec::new();
        if let Some(url) = &self.ntfy {
            out.push(Arc::new(Ntfy::new(url, &read(NTFY_TOKEN_FILE)?)?));
        }
        if let Some(options) = self.slack {
            let url = read(SLACK_WEBHOOK_FILE)?;
            let slack =
                Slack::new(&url, options).map_err(|e| format!("{SLACK_WEBHOOK_FILE}: {e}"))?;
            out.push(Arc::new(slack));
        }
        for &name in &self.destinations {
            let file = format!("{name}.json");
            let data = read(&file)?;
            let invalid = |e: String| format!("{file}: {e}");
            out.push(match name {
                "gotify" => Arc::new(Gotify::new(&data).map_err(invalid)?),
                "pushover" => Arc::new(Pushover::new(&data).map_err(invalid)?),
                "matrix" => Arc::new(Matrix::new(&data).map_err(invalid)?),
                "signal" => Arc::new(Signal::new(&data).map_err(invalid)?),
                "email" => Arc::new(Email::new(&data).map_err(invalid)?),
                "webhook" => Arc::new(Webhook::new(&data).map_err(invalid)?),
                _ => return Err("unknown notifier".into()),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{seal_file, temp_dir, write_private};

    fn console(pairs: &[(&str, &str)]) -> Result<NotifierSettings, String> {
        NotifierSettings::from_lookup(&Vars::CONSOLE, false, |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.to_string())
        })
    }

    const NTFY: [(&str, &str); 2] = [
        ("BOOPIE_NTFY_URL", "https://ntfy.example.com"),
        ("BOOPIE_NTFY_TOPIC", "approvals"),
    ];

    #[test]
    fn defaults_and_explicit_selection() {
        let err =
            NotifierSettings::from_lookup(&Vars::BROKER, true, |_| None).expect_err("no ntfy");
        assert_eq!(err, "AAC_BROKER_NTFY_URL is not set");
        assert!(console(&[]).expect("quiet").is_empty());
        assert_eq!(console(&NTFY).expect("ntfy").names(), ["ntfy"]);
        assert_eq!(
            console(&NTFY[..1]).expect_err("half"),
            "BOOPIE_NTFY_TOPIC is not set"
        );
        assert_eq!(
            console(&NTFY[1..]).expect_err("half"),
            "BOOPIE_NTFY_URL is not set"
        );
        assert_eq!(
            console(&[("BOOPIE_NOTIFIERS", "slack,ntfy")]).expect_err("ntfy unset"),
            "BOOPIE_NTFY_URL is not set"
        );
        let mut pairs = NTFY.to_vec();
        pairs.push(("BOOPIE_NOTIFIERS", ""));
        assert_eq!(console(&pairs).expect("empty is unset").names(), ["ntfy"]);
        pairs[2] = ("BOOPIE_NOTIFIERS", "slack");
        let s = console(&pairs).expect("slack only");
        assert_eq!(s.names(), ["slack"]);
        assert_eq!(s.ntfy, None);
        assert_eq!(s.slack, Some(SlackOptions::default()));
        pairs.push(("BOOPIE_SLACK_MENTION", "here"));
        pairs[2] = ("BOOPIE_NOTIFIERS", " ntfy , slack , webhook ");
        let s = console(&pairs).expect("all");
        assert_eq!(s.names(), ["ntfy", "slack", "webhook"]);
        assert_eq!(s.slack, Some(SlackOptions { here_on_high: true }));
    }

    #[test]
    fn bad_lists_and_mentions_are_refused() {
        for (list, want) in [
            ("ntfy,", "BOOPIE_NOTIFIERS: has an empty entry"),
            ("slack,slack", "BOOPIE_NOTIFIERS: slack is listed twice"),
            ("email, email", "BOOPIE_NOTIFIERS: email is listed twice"),
            (
                "https://hooks.example.com/SECRET",
                "BOOPIE_NOTIFIERS: unknown notifier",
            ),
            ("Slack", "BOOPIE_NOTIFIERS: unknown notifier"),
        ] {
            assert_eq!(
                console(&[("BOOPIE_NOTIFIERS", list)]).expect_err(list),
                want
            );
        }
        let err = console(&[
            ("BOOPIE_NOTIFIERS", "slack"),
            ("BOOPIE_SLACK_MENTION", "channel"),
        ])
        .expect_err("channel");
        assert_eq!(err, "BOOPIE_SLACK_MENTION: must be here, or unset");
        let err = console(&[
            ("BOOPIE_NOTIFIERS", "ntfy"),
            ("BOOPIE_NTFY_URL", "http://ntfy.example.com"),
            ("BOOPIE_NTFY_TOPIC", "approvals"),
        ])
        .expect_err("http");
        assert!(err.starts_with("BOOPIE_NTFY_URL: "), "{err}");
    }

    #[tokio::test]
    async fn build_reads_only_the_listed_credentials() {
        let slack = console(&[("BOOPIE_NOTIFIERS", "slack")]).expect("settings");
        let built = slack
            .build(|file| {
                assert_eq!(file, SLACK_WEBHOOK_FILE);
                Ok(Zeroizing::new(
                    "https://hooks.example.com/services/T0/B0/x".into(),
                ))
            })
            .expect("slack");
        assert_eq!(built[0].name(), "slack");
        let err = slack
            .build(|_| Ok(Zeroizing::new("http://hooks.example.com/SECRET".into())))
            .err()
            .expect("http");
        assert_eq!(err, "slack_webhook_url: must start with https://");
        let built = console(&NTFY)
            .expect("ntfy")
            .build(|file| {
                assert_eq!(file, NTFY_TOKEN_FILE);
                Ok(Zeroizing::new("tk_test".into()))
            })
            .expect("ntfy");
        assert_eq!(built[0].name(), "ntfy");
    }

    #[test]
    fn setup_requests_the_same_files_as_the_broker() {
        let root = temp_dir("notifier-setup");
        let deploy = root.join("deploy");
        let creds = root.join("secrets");
        std::fs::create_dir(&deploy).expect("deploy");
        std::fs::create_dir(&creds).expect("creds");
        let script = deploy.join("init-secrets.sh");
        std::fs::copy("deploy/init-secrets.sh", &script).expect("script");
        for name in [
            "identity",
            "fingerprint",
            "psks.json",
            "items.json",
            "postgres_password",
        ] {
            write_private(&creds.join(name), b"fixture");
        }
        let run = |list: &str| {
            std::process::Command::new("sh")
                .arg(&script)
                .env(Vars::BROKER.list, list)
                .output()
                .expect("setup")
        };
        let list = DESTINATIONS.join(", ");
        let missing = run(&list);
        assert_eq!(missing.status.code(), Some(2));
        let errors = String::from_utf8_lossy(&missing.stderr);
        assert!(!errors.contains("ntfy_token") && !errors.contains("slack_webhook_url"));
        for &name in DESTINATIONS {
            assert!(errors.contains(&format!("secrets/{name}.json")));
            write_private(&creds.join(format!("{name}.json.sealed")), b"fixture");
        }
        assert!(run(&list).status.success());
        for invalid in ["signal,signal", "email,", "unknown-marker"] {
            let result = run(invalid);
            assert!(!result.status.success());
            assert!(!String::from_utf8_lossy(&result.stderr).contains("marker"));
        }
        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[tokio::test]
    async fn both_readers_require_private_selected_files_and_reject_conflicts() {
        use crate::secrets::load_notifier;
        let dir = temp_dir("destinations");
        let key = crate::sealed::SealKey::generate();
        let data = br#"{"url":"https://example.com/marker"}"#;
        seal_file(&dir, &key, "webhook.json", data);
        write_private(&dir.join("gotify.json"), b"{invalid-marker}");
        let settings = console(&[("BOOPIE_NOTIFIERS", "webhook")]).expect("settings");
        let broker = || settings.build(|name| load_notifier(&dir, name));
        let console = || crate::console::notifier(&dir, &settings);
        assert!(broker().is_ok() && console().is_ok());
        write_private(&dir.join("webhook.json"), data);
        assert!(broker().is_err() && console().is_err());
        std::fs::remove_file(dir.join("webhook.json.sealed")).expect("remove");
        assert!(broker().is_ok() && console().is_ok());
        let path = dir.join("webhook.json");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("mode");
        assert!(broker().is_err() && console().is_err());
        std::fs::remove_file(&path).expect("remove");
        for invalid in [
            b"{invalid-marker}".to_vec(),
            [data.as_slice(), b"\n\n"].concat(),
            vec![b'x'; 4097],
        ] {
            write_private(&dir.join("webhook.json"), &invalid);
            for error in [broker().err(), console().err()] {
                let error = error.expect("invalid");
                assert!(error.contains("webhook.json") && !error.contains("marker"));
            }
        }
    }
}
