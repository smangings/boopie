//! Addresses (from the environment) and fixed timings.

use std::time::Duration;

use crate::push::{NotifierSettings, Vars};

/// Relay used unless `AAC_BROKER_RELAY_URL` names another (same as `aac`'s default).
pub const DEFAULT_RELAY_URL: &str = "wss://ap.lesspassword.dev";

/// The page's public origin, e.g. `https://aac.example.com`. Required.
pub const ORIGIN_VAR: &str = "AAC_BROKER_ORIGIN";
/// The notifiers pushes go to: a comma-separated list of implementations.
/// Optional; default `ntfy`.
pub const NOTIFIERS_VAR: &str = "AAC_BROKER_NOTIFIERS";
/// The ntfy server, e.g. `https://ntfy.example.com`. Required when ntfy is a
/// notifier.
pub const NTFY_URL_VAR: &str = "AAC_BROKER_NTFY_URL";
/// The ntfy topic approval pushes go to, e.g. `approvals`. Required when
/// ntfy is a notifier.
pub const NTFY_TOPIC_VAR: &str = "AAC_BROKER_NTFY_TOPIC";
/// `here` adds `@here` to high-priority Slack pushes. Optional; default none.
pub const SLACK_MENTION_VAR: &str = "AAC_BROKER_SLACK_MENTION";
/// The relay, `wss://` only. Optional; default [`DEFAULT_RELAY_URL`].
pub const RELAY_URL_VAR: &str = "AAC_BROKER_RELAY_URL";

/// Where the broker is reached and where it pushes. There are no built-in
/// defaults for the page or a notifier: each deployment sets its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoints {
    /// The page's only accepted `Origin`, and the base of every link in a push.
    pub origin: String,
    /// At least one notifier: ntfy unless [`NOTIFIERS_VAR`] says otherwise.
    pub notifiers: NotifierSettings,
    pub relay_url: String,
}

impl Endpoints {
    /// Reads the variables above through `get` (`std::env::var` in the binary).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let required = |name: &str| match get(name) {
            Some(v) if !v.is_empty() => Ok(v),
            _ => Err(format!("{name} is not set")),
        };
        let origin = required(ORIGIN_VAR)?;
        check_origin(&origin).map_err(|e| format!("{ORIGIN_VAR}: {e}"))?;
        let notifiers = NotifierSettings::from_lookup(&Vars::BROKER, true, &get)?;
        let relay_url = match get(RELAY_URL_VAR) {
            None => DEFAULT_RELAY_URL.to_owned(),
            Some(url) if url.starts_with("wss://") && url.len() > "wss://".len() => url,
            Some(_) => return Err(format!("{RELAY_URL_VAR} must start with wss://")),
        };
        Ok(Self {
            origin,
            notifiers,
            relay_url,
        })
    }
}

/// `https://host[:port]`, lowercase, no path or trailing slash: exactly what a
/// browser sends as `Origin`, which the page compares byte for byte.
pub fn check_origin(origin: &str) -> Result<(), String> {
    let host = origin
        .strip_prefix("https://")
        .ok_or("must start with https://")?;
    check_authority(host)
}

/// `https://host[:port]` with an optional path, no trailing slash.
pub(crate) fn check_ntfy_server(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("must start with https://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    check_authority(host)?;
    if url.ends_with('/') {
        return Err("must not end with /".into());
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err("path has characters other than A-Z a-z 0-9 / . _ -".into());
    }
    Ok(())
}

/// ntfy's own rule for topic names.
pub(crate) fn check_ntfy_topic(topic: &str) -> Result<(), String> {
    if topic.len() > 64
        || !topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("must be 1-64 of A-Z a-z 0-9 _ -".into());
    }
    Ok(())
}

fn check_authority(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("has no host".into());
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err("host must be lowercase letters, digits, . - and an optional :port, with no path or trailing /".into());
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub schedule: crate::schedule::Schedule,
    pub control_directory: Option<std::path::PathBuf>,
    pub origin: String,
    /// Hard expiry after receipt. Below `aac run`'s 120 s default timeout.
    pub expiry: Duration,
    /// When the reminder push goes out if nobody answered.
    pub reminder: Duration,
    /// Most requests waiting at once; more are denied at once.
    pub max_waiting: usize,
    /// How long a finished request stays on the page.
    pub keep_finished: Duration,
    /// How long a request ID is remembered for the replay check.
    pub replay_window_secs: u64,
    /// How long a CSRF token stays valid.
    pub csrf_ttl: Duration,
    /// Longest "approve for N minutes".
    pub max_window_minutes: u32,
}

pub(crate) const REPLAY_WINDOW_SECS: u64 = 24 * 3600;

impl Settings {
    /// The fixed timings, for the page at `origin`.
    pub fn new(origin: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            schedule: Default::default(),
            control_directory: None,
            expiry: Duration::from_secs(100),
            reminder: Duration::from_secs(45),
            max_waiting: 16,
            keep_finished: Duration::from_secs(3600),
            replay_window_secs: REPLAY_WINDOW_SECS,
            csrf_ttl: Duration::from_secs(30 * 60),
            max_window_minutes: 120,
        }
    }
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

    const GOOD: [(&str, &str); 3] = [
        (ORIGIN_VAR, "https://aac.example.com"),
        (NTFY_URL_VAR, "https://ntfy.example.com"),
        (NTFY_TOPIC_VAR, "approvals"),
    ];

    #[test]
    fn reads_required_values_and_defaults_the_relay() {
        let e = Endpoints::from_lookup(lookup(&GOOD)).expect("ok");
        assert_eq!(e.origin, "https://aac.example.com");
        assert_eq!(
            e.notifiers.ntfy.as_deref(),
            Some("https://ntfy.example.com/approvals")
        );
        assert_eq!(e.notifiers.slack, None);
        assert_eq!(e.relay_url, DEFAULT_RELAY_URL);

        let mut with_relay = GOOD.to_vec();
        with_relay.push((RELAY_URL_VAR, "wss://relay.example.com"));
        let e = Endpoints::from_lookup(lookup(&with_relay)).expect("ok");
        assert_eq!(e.relay_url, "wss://relay.example.com");
    }

    #[test]
    fn a_slack_only_broker_needs_no_ntfy_settings() {
        let e = Endpoints::from_lookup(lookup(&[
            (ORIGIN_VAR, "https://aac.example.com"),
            (NOTIFIERS_VAR, "slack"),
            (SLACK_MENTION_VAR, "here"),
        ]))
        .expect("ok");
        assert_eq!(e.notifiers.names(), ["slack"]);
        assert_eq!(e.notifiers.ntfy, None);
        let mut both = GOOD.to_vec();
        both.push((NOTIFIERS_VAR, "ntfy,slack"));
        let e = Endpoints::from_lookup(lookup(&both)).expect("both");
        assert_eq!(e.notifiers.names(), ["ntfy", "slack"]);
    }

    #[test]
    fn each_required_value_is_named_when_missing() {
        for (missing, _) in GOOD {
            let rest: Vec<_> = GOOD
                .iter()
                .copied()
                .filter(|(k, _)| *k != missing)
                .collect();
            let err = Endpoints::from_lookup(lookup(&rest)).expect_err("missing");
            assert_eq!(err, format!("{missing} is not set"));
            let mut empty = rest.clone();
            empty.push((missing, ""));
            assert!(Endpoints::from_lookup(lookup(&empty)).is_err());
        }
    }

    #[test]
    fn bad_values_are_refused() {
        let long = "x".repeat(65);
        let bad = [
            (ORIGIN_VAR, "http://aac.example.com"),
            (ORIGIN_VAR, "https://aac.example.com/"),
            (ORIGIN_VAR, "https://aac.example.com/x"),
            (ORIGIN_VAR, "https://AAC.example.com"),
            (ORIGIN_VAR, "https://"),
            (NTFY_URL_VAR, "http://ntfy.example.com"),
            (NTFY_URL_VAR, "https://ntfy.example.com/"),
            (NTFY_URL_VAR, "https://ntfy.example.com/a b"),
            (NTFY_TOPIC_VAR, "a/b"),
            (NTFY_TOPIC_VAR, long.as_str()),
            (RELAY_URL_VAR, "ws://relay.example.com"),
            (RELAY_URL_VAR, "wss://"),
        ];
        for (key, value) in bad {
            let mut pairs: Vec<_> = GOOD.iter().copied().filter(|(k, _)| *k != key).collect();
            pairs.push((key, value));
            let err = Endpoints::from_lookup(lookup(&pairs)).expect_err(value);
            assert!(err.starts_with(key), "{err}");
        }
        let mut sub = GOOD.to_vec();
        sub[1] = (NTFY_URL_VAR, "https://example.com:8443/ntfy");
        let e = Endpoints::from_lookup(lookup(&sub)).expect("server with a path");
        assert_eq!(
            e.notifiers.ntfy.as_deref(),
            Some("https://example.com:8443/ntfy/approvals")
        );
        sub[0] = (ORIGIN_VAR, "https://aac.example.com:8443");
        assert!(Endpoints::from_lookup(lookup(&sub)).is_ok());
    }
}
