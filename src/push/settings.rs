//! Which notifier implementations to start, read from the environment, and
//! building them from their credential files.
//!
//! `<PREFIX>_NOTIFIERS` is a comma-separated list of `ntfy` and `slack`.
//! Only the listed implementations are started, and only their settings and
//! credential files are read. Unset (or empty), the broker uses ntfy, and the
//! console uses ntfy when either of its ntfy variables is set, as before.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::{Deliver, Ntfy, Slack};
use crate::config::{check_ntfy_server, check_ntfy_topic};
use crate::secrets::SLACK_WEBHOOK_FILE;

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
}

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
        let (ntfy, slack) = match set(vars.list) {
            Some(list) => parse_list(vars.list, &list)?,
            None => (
                ntfy_by_default || set(vars.ntfy_url).is_some() || set(vars.ntfy_topic).is_some(),
                false,
            ),
        };
        let required = |name: &str| set(name).ok_or_else(|| format!("{name} is not set"));
        let ntfy = if ntfy {
            let server = required(vars.ntfy_url)?;
            check_ntfy_server(&server).map_err(|e| format!("{}: {e}", vars.ntfy_url))?;
            let topic = required(vars.ntfy_topic)?;
            check_ntfy_topic(&topic).map_err(|e| format!("{}: {e}", vars.ntfy_topic))?;
            Some(format!("{server}/{topic}"))
        } else {
            None
        };
        let slack = if slack {
            let here_on_high = match set(vars.slack_mention).as_deref() {
                None => false,
                Some("here") => true,
                Some(_) => return Err(format!("{}: must be here, or unset", vars.slack_mention)),
            };
            Some(SlackOptions { here_on_high })
        } else {
            None
        };
        Ok(Self { ntfy, slack })
    }

    pub fn is_empty(&self) -> bool {
        self.ntfy.is_none() && self.slack.is_none()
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
        out
    }

    /// Reads the credential of each listed implementation, and only those.
    /// Each binary passes its own reader, with its own file rules.
    pub fn build(
        &self,
        ntfy_token: impl FnOnce() -> Result<Zeroizing<String>, String>,
        slack_webhook_url: impl FnOnce() -> Result<Zeroizing<String>, String>,
    ) -> Result<Vec<Arc<dyn Deliver>>, String> {
        let mut out: Vec<Arc<dyn Deliver>> = Vec::new();
        if let Some(url) = &self.ntfy {
            let token = ntfy_token()?;
            out.push(Arc::new(Ntfy::new(url, &token)?));
        }
        if let Some(options) = self.slack {
            let url = slack_webhook_url()?;
            let slack =
                Slack::new(&url, options).map_err(|e| format!("{SLACK_WEBHOOK_FILE}: {e}"))?;
            out.push(Arc::new(slack));
        }
        Ok(out)
    }
}

/// `(ntfy, slack)` from a list such as `ntfy,slack`.
fn parse_list(var: &str, list: &str) -> Result<(bool, bool), String> {
    let (mut ntfy, mut slack) = (false, false);
    for name in list.split(',').map(str::trim) {
        let seen = match name {
            "ntfy" => &mut ntfy,
            "slack" => &mut slack,
            "" => return Err(format!("{var}: has an empty entry")),
            _ => return Err(format!("{var}: unknown notifier (known: ntfy, slack)")),
        };
        if *seen {
            return Err(format!("{var}: {name} is listed twice"));
        }
        *seen = true;
    }
    Ok((ntfy, slack))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| map.get(k).cloned()
    }

    const NTFY: [(&str, &str); 2] = [
        ("BOOPIE_NTFY_URL", "https://ntfy.example.com"),
        ("BOOPIE_NTFY_TOPIC", "approvals"),
    ];

    fn console(pairs: &[(&str, &str)]) -> Result<NotifierSettings, String> {
        NotifierSettings::from_lookup(&Vars::CONSOLE, false, lookup(pairs))
    }

    #[test]
    fn with_no_list_the_broker_needs_ntfy_as_before() {
        let get = lookup(&[
            ("AAC_BROKER_NTFY_URL", "https://ntfy.example.com"),
            ("AAC_BROKER_NTFY_TOPIC", "approvals"),
        ]);
        let s = NotifierSettings::from_lookup(&Vars::BROKER, true, get).expect("ok");
        assert_eq!(
            s.ntfy.as_deref(),
            Some("https://ntfy.example.com/approvals")
        );
        assert_eq!(s.slack, None);
        let err =
            NotifierSettings::from_lookup(&Vars::BROKER, true, lookup(&[])).expect_err("no ntfy");
        assert_eq!(err, "AAC_BROKER_NTFY_URL is not set");
    }

    #[test]
    fn with_no_list_the_console_infers_ntfy_as_before() {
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
        let mut empty = NTFY.to_vec();
        empty.push(("BOOPIE_NOTIFIERS", ""));
        assert_eq!(console(&empty).expect("empty is unset").names(), ["ntfy"]);
    }

    #[test]
    fn a_list_starts_only_what_it_names() {
        let mut pairs = NTFY.to_vec();
        pairs.push(("BOOPIE_NOTIFIERS", "slack"));
        let s = console(&pairs).expect("slack only");
        assert_eq!(s.names(), ["slack"]);
        assert_eq!(s.ntfy, None);
        assert_eq!(s.slack, Some(SlackOptions::default()));

        let s = console(&[("BOOPIE_NOTIFIERS", " slack , ntfy ")]);
        assert_eq!(s.expect_err("ntfy unset"), "BOOPIE_NTFY_URL is not set");

        pairs.push(("BOOPIE_SLACK_MENTION", "here"));
        pairs[2] = ("BOOPIE_NOTIFIERS", "ntfy,slack");
        let s = console(&pairs).expect("both");
        assert_eq!(s.names(), ["ntfy", "slack"]);
        assert_eq!(s.slack, Some(SlackOptions { here_on_high: true }));
    }

    #[test]
    fn bad_lists_and_mentions_are_refused() {
        for (list, want) in [
            ("ntfy,", "BOOPIE_NOTIFIERS: has an empty entry"),
            ("slack,slack", "BOOPIE_NOTIFIERS: slack is listed twice"),
            (
                "email",
                "BOOPIE_NOTIFIERS: unknown notifier (known: ntfy, slack)",
            ),
            (
                "https://hooks.example.com/SECRET",
                "BOOPIE_NOTIFIERS: unknown notifier (known: ntfy, slack)",
            ),
            (
                "Slack",
                "BOOPIE_NOTIFIERS: unknown notifier (known: ntfy, slack)",
            ),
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
        let none = || -> Result<Zeroizing<String>, String> { panic!("not listed") };
        let slack_only = NotifierSettings {
            ntfy: None,
            slack: Some(SlackOptions::default()),
        };
        let built = slack_only
            .build(none, || {
                Ok(Zeroizing::new(
                    "https://hooks.example.com/services/T0/B0/x".into(),
                ))
            })
            .expect("slack");
        assert_eq!(
            built.iter().map(|d| d.name()).collect::<Vec<_>>(),
            ["slack"]
        );

        let err = slack_only
            .build(none, || {
                Ok(Zeroizing::new(
                    "http://hooks.example.com/services/T0/B0/SECRET".into(),
                ))
            })
            .err()
            .expect("http");
        assert_eq!(err, "slack_webhook_url: must start with https://");

        let ntfy_only = NotifierSettings {
            ntfy: Some("https://ntfy.example.com/approvals".into()),
            slack: None,
        };
        let built = ntfy_only
            .build(|| Ok(Zeroizing::new("tk_test".into())), none)
            .expect("ntfy");
        assert_eq!(built.iter().map(|d| d.name()).collect::<Vec<_>>(), ["ntfy"]);
    }
}
