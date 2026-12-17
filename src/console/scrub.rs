//! Takes the injected value, and well-known token formats, out of an
//! upstream response before the agent reads it.
//!
//! The agent never holds a service's credential, so a service that echoes
//! it back (a debug route that returns the request headers, a redirect that
//! keeps the query, an error page that quotes the URL) must not undo that.
//! The proxy reads the whole response, at most 1 MiB, before it writes a
//! byte, so every search here is one linear pass over a bounded buffer: one
//! `memmem` pass for each encoded form of the value, and one regex pass for
//! each token format. The `regex` crate runs in time linear in the input.
//!
//! This guards against an echo. A value the upstream changes in any other
//! way (hashes, splits, reverses, compresses, or returns in pieces) is not
//! found.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use regex::bytes::Regex;
use zeroize::Zeroizing;

use super::config::Placement;

/// What replaces each match.
pub(crate) const REDACTED: &str = "[redacted]";

/// A value shorter than this is not looked for: a match that short would
/// rewrite ordinary text. The basic-auth header made from it still is.
pub(crate) const MIN_VALUE_LEN: usize = 8;

/// The kind recorded for a match of the injected value.
pub(crate) const VALUE: &str = "value";

/// Token formats that are credentials wherever they appear. Each has a fixed
/// prefix or framing that ordinary text does not. ASCII rules (`(?-u)`), so
/// a body that is not UTF-8 is searched the same way.
const PATTERNS: &[(&str, &str)] = &[
    (
        "private_key",
        r"(?s-u)-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\z)",
    ),
    (
        "jwt",
        r"(?-u)\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    ),
    (
        "github_token",
        r"(?-u)\b(?:gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{22,244})\b",
    ),
    (
        "gitlab_token",
        r"(?-u)\bgl(?:pat|dt|rt|ptt|oas|soat|cbt|ft|imt|agent)-[A-Za-z0-9_-]{20,}",
    ),
    (
        "slack_token",
        r"(?-u)\b(?:xox[abeoprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]+-[A-Za-z0-9-]{10,})",
    ),
    ("sk_api_key", r"(?-u)\bsk-[A-Za-z0-9_-]{32,}"),
    ("stripe_key", r"(?-u)\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("google_api_key", r"(?-u)\bAIza[A-Za-z0-9_-]{35}"),
    ("npm_token", r"(?-u)\bnpm_[A-Za-z0-9]{36}\b"),
    ("pypi_token", r"(?-u)\bpypi-AgE[A-Za-z0-9_-]{50,}"),
];

static COMPILED: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    PATTERNS
        .iter()
        .map(|(name, pattern)| (*name, Regex::new(pattern).expect("built-in pattern")))
        .collect()
});

/// The names of the token formats, for the docs and the tests.
#[cfg(test)]
pub(crate) fn pattern_names() -> Vec<&'static str> {
    PATTERNS.iter().map(|(name, _)| *name).collect()
}

/// How many matches were replaced, by kind: [`VALUE`] or a format's name.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Redactions(BTreeMap<&'static str, usize>);

impl Redactions {
    pub fn total(&self) -> usize {
        self.0.values().sum()
    }

    pub fn counts(&self) -> &BTreeMap<&'static str, usize> {
        &self.0
    }
}

/// The searches for one upstream response.
pub(crate) struct Scrubber {
    forms: Vec<Zeroizing<String>>,
    patterns: bool,
}

impl Scrubber {
    /// `value` is the credential just placed on the request. `patterns`
    /// adds the token formats; the value is always looked for.
    pub fn new(placement: &Placement, value: &str, patterns: bool) -> Self {
        Self {
            forms: value_forms(placement, value),
            patterns,
        }
    }

    /// `text` with every match replaced by [`REDACTED`], or `None` when
    /// nothing matched. Overlapping matches become one replacement, counted
    /// as the value when any part of it was the value.
    pub fn scrub(&self, text: &[u8], found: &mut Redactions) -> Option<Vec<u8>> {
        let mut hits: Vec<(usize, usize, &'static str)> = Vec::new();
        for form in &self.forms {
            let needle = form.as_bytes();
            for start in memchr::memmem::find_iter(text, needle) {
                hits.push((start, start + needle.len(), VALUE));
            }
        }
        if self.patterns {
            for (name, regex) in COMPILED.iter() {
                for m in regex.find_iter(text) {
                    hits.push((m.start(), m.end(), name));
                }
            }
        }
        if hits.is_empty() {
            return None;
        }
        hits.sort_unstable_by_key(|&(start, end, kind)| {
            (start, std::cmp::Reverse(end), kind != VALUE)
        });
        let mut out = Vec::with_capacity(text.len());
        let mut at = 0;
        let mut emit = |out: &mut Vec<u8>, (start, end, kind): (usize, usize, &'static str)| {
            out.extend_from_slice(&text[at..start]);
            out.extend_from_slice(REDACTED.as_bytes());
            at = end;
            *found.0.entry(kind).or_default() += 1;
        };
        let mut current = hits[0];
        for &(start, end, kind) in &hits[1..] {
            if start < current.1 {
                current.1 = current.1.max(end);
                if kind == VALUE {
                    current.2 = VALUE;
                }
            } else {
                emit(&mut out, current);
                current = (start, end, kind);
            }
        }
        emit(&mut out, current);
        out.extend_from_slice(&text[at..]);
        Some(out)
    }
}

/// Every way an upstream is likely to write the value back: as sent, URL
/// encoded, JSON or HTML escaped, and for basic auth, the encoded header.
fn value_forms(placement: &Placement, value: &str) -> Vec<Zeroizing<String>> {
    let mut forms: Vec<Zeroizing<String>> = Vec::new();
    let mut add = |form: Zeroizing<String>| {
        if form.len() >= MIN_VALUE_LEN && !forms.iter().any(|f| f.as_str() == form.as_str()) {
            forms.push(form);
        }
    };
    if value.len() >= MIN_VALUE_LEN {
        add(Zeroizing::new(value.to_owned()));
        for upper in [true, false] {
            for keep_colon in [true, false] {
                add(percent(value, upper, keep_colon, false));
            }
            add(percent(value, upper, true, true));
        }
        for style in ESCAPES {
            add(escape(value, *style));
        }
    }
    if let Placement::Basic { user } = placement {
        let pair = Zeroizing::new(format!("{user}:{value}"));
        for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
            add(Zeroizing::new(engine.encode(pair.as_bytes())));
        }
    }
    forms
}

/// `%XX` for every byte but the unreserved ones (and `:` when kept), with
/// upper or lower case hex. `plus` writes a space as `+`, as a form does.
fn percent(value: &str, upper: bool, keep_colon: bool, plus: bool) -> Zeroizing<String> {
    let hex: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 3));
    for b in value.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~')
            || (keep_colon && b == b':')
        {
            out.push(char::from(b));
        } else if plus && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(hex[usize::from(b >> 4)]));
            out.push(char::from(hex[usize::from(b & 0x0f)]));
        }
    }
    out
}

type Escape = fn(u8) -> Option<&'static str>;

/// JSON as common encoders write it, then HTML as common templates do.
const ESCAPES: &[Escape] = &[
    |b| match b {
        b'"' => Some("\\\""),
        b'\\' => Some("\\\\"),
        _ => None,
    },
    |b| match b {
        b'"' => Some("\\\""),
        b'\\' => Some("\\\\"),
        b'/' => Some("\\/"),
        _ => None,
    },
    |b| match b {
        b'"' => Some("\\\""),
        b'\\' => Some("\\\\"),
        b'<' => Some("\\u003c"),
        b'>' => Some("\\u003e"),
        b'&' => Some("\\u0026"),
        _ => None,
    },
    |b| match b {
        b'"' => Some("\\u0022"),
        b'\\' => Some("\\\\"),
        b'<' => Some("\\u003C"),
        b'>' => Some("\\u003E"),
        b'&' => Some("\\u0026"),
        b'\'' => Some("\\u0027"),
        b'+' => Some("\\u002B"),
        b'`' => Some("\\u0060"),
        _ => None,
    },
    |b| match b {
        b'&' => Some("&amp;"),
        b'<' => Some("&lt;"),
        b'>' => Some("&gt;"),
        b'"' => Some("&quot;"),
        b'\'' => Some("&#39;"),
        _ => None,
    },
    |b| match b {
        b'&' => Some("&amp;"),
        b'<' => Some("&lt;"),
        b'>' => Some("&gt;"),
        b'"' => Some("&#34;"),
        b'\'' => Some("&#39;"),
        _ => None,
    },
    |b| match b {
        b'&' => Some("&amp;"),
        b'<' => Some("&lt;"),
        b'>' => Some("&gt;"),
        b'"' => Some("&quot;"),
        b'\'' => Some("&#x27;"),
        _ => None,
    },
];

fn escape(value: &str, style: Escape) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 6));
    for b in value.bytes() {
        match style(b) {
            Some(text) => out.push_str(text),
            None => out.push(char::from(b)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    fn header() -> Placement {
        Placement::Header {
            name: "authorization".into(),
            prefix: "Bearer ".into(),
        }
    }

    fn scrub(scrubber: &Scrubber, text: &str) -> (String, Redactions) {
        let mut found = Redactions::default();
        let out = scrubber.scrub(text.as_bytes(), &mut found).map_or_else(
            || text.to_string(),
            |out| String::from_utf8(out).expect("utf-8"),
        );
        (out, found)
    }

    /// Synthetic tokens, built here so the source holds no token-shaped
    /// literal. None of them is a real credential.
    fn samples() -> Vec<(&'static str, String)> {
        let alnum = |n: usize| "Ab3x".repeat(n.div_ceil(4))[..n].to_string();
        let b64url = |n: usize| "Ab-_9z".repeat(n.div_ceil(6))[..n].to_string();
        vec![
            (
                "private_key",
                format!(
                    "-----BEGIN RSA PRIVATE KEY-----\\n{}\\n-----END RSA PRIVATE KEY-----",
                    alnum(64)
                ),
            ),
            (
                "jwt",
                format!("eyJ{}.eyJ{}.{}", b64url(16), b64url(24), b64url(32)),
            ),
            ("github_token", format!("ghp_{}", alnum(36))),
            ("github_token", format!("github_pat_{}", alnum(40))),
            ("gitlab_token", format!("glpat-{}", b64url(20))),
            ("slack_token", format!("xoxb-{}-{}", alnum(12), alnum(24))),
            ("slack_token", format!("xapp-1-{}", alnum(20))),
            ("sk_api_key", format!("sk-{}", b64url(40))),
            ("stripe_key", format!("sk_live_{}", alnum(24))),
            ("google_api_key", format!("AIza{}", b64url(35))),
            ("npm_token", format!("npm_{}", alnum(36))),
            ("pypi_token", format!("pypi-AgE{}", b64url(60))),
        ]
    }

    #[test]
    fn every_form_of_the_value_is_replaced() {
        let value = "s3cr+t/v&l\"ue:<x>'`";
        let scrubber = Scrubber::new(&header(), value, false);
        let forms = [
            value.to_string(),
            "s3cr%2Bt%2Fv%26l%22ue:%3Cx%3E%27%60".into(),
            "s3cr%2bt%2fv%26l%22ue:%3cx%3e%27%60".into(),
            "s3cr%2Bt%2Fv%26l%22ue%3A%3Cx%3E%27%60".into(),
            r#"s3cr+t/v&l\"ue:<x>'`"#.into(),
            r#"s3cr+t\/v&l\"ue:<x>'`"#.into(),
            r#"s3cr+t/v\u0026l\"ue:\u003cx\u003e'`"#.into(),
            r"s3cr\u002Bt/v\u0026l\u0022ue:\u003Cx\u003E\u0027\u0060".into(),
            "s3cr+t/v&amp;l&quot;ue:&lt;x&gt;&#39;`".into(),
            "s3cr+t/v&amp;l&#34;ue:&lt;x&gt;&#39;`".into(),
            "s3cr+t/v&amp;l&quot;ue:&lt;x&gt;&#x27;`".into(),
        ];
        for form in forms {
            let text = format!("{{\"echo\":\"{form}\",\"ok\":1}}");
            let (out, found) = scrub(&scrubber, &text);
            assert_eq!(out, "{\"echo\":\"[redacted]\",\"ok\":1}", "{form}");
            assert_eq!(found.counts().get(VALUE), Some(&1), "{form}");
        }
        let spaced = Scrubber::new(&header(), "two words here", false);
        let (out, _) = scrub(&spaced, "q=two+words+here&x=two%20words%20here");
        assert_eq!(out, "q=[redacted]&x=[redacted]");
    }

    #[test]
    fn the_basic_header_is_replaced_and_a_short_value_is_not() {
        let basic = Placement::Basic { user: "api".into() };
        // base64("api:pw") and base64("api:s3cret-pass")
        let short = Scrubber::new(&basic, "pw", false);
        let (out, found) = scrub(&short, "Authorization: Basic YXBpOnB3 pw");
        assert_eq!(out, "Authorization: Basic [redacted] pw");
        assert_eq!(found.total(), 1);
        let long = Scrubber::new(&basic, "s3cret-pass", false);
        let (out, found) = scrub(
            &long,
            "Basic YXBpOnMzY3JldC1wYXNz, again YXBpOnMzY3JldC1wYXNz and s3cret-pass",
        );
        assert_eq!(out, "Basic [redacted], again [redacted] and [redacted]");
        assert_eq!(found.counts().get(VALUE), Some(&3));
        let seven = Scrubber::new(&header(), "abcdefg", true);
        assert_eq!(scrub(&seven, "abcdefg").0, "abcdefg");
    }

    #[test]
    fn known_token_formats_are_replaced_only_when_asked() {
        let names = pattern_names();
        let on = Scrubber::new(&header(), "unrelated-value", true);
        let off = Scrubber::new(&header(), "unrelated-value", false);
        for (name, token) in samples() {
            assert!(names.contains(&name), "{name}");
            let text = format!("before \"{token}\" after");
            let (out, found) = scrub(&on, &text);
            assert_eq!(out, "before \"[redacted]\" after", "{name}: {token}");
            assert_eq!(found.counts().get(name), Some(&1), "{name}");
            assert_eq!(scrub(&off, &text).0, text, "{name}");
        }
        for name in &names {
            assert!(
                samples().iter().any(|(n, _)| n == name),
                "{name} has no sample"
            );
        }
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        let scrubber = Scrubber::new(&header(), "unrelated-value", true);
        let alnum36 = "Ab3x".repeat(9);
        for text in [
            "a task-list and a disk-image are not keys",
            "ghp_short and xoxb-short and sk-short",
            "sha256 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
            "eyJhbGciOi is only half of a token",
            "{\"id\":\"5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37\"}",
            &format!("myghp_{alnum36}"),
        ] {
            assert_eq!(scrub(&scrubber, text).0, text);
        }
    }

    #[test]
    fn overlaps_become_one_replacement_and_a_key_without_an_end_is_cut_to_the_end() {
        let token = format!("ghp_{}", "Ab3x".repeat(9));
        let scrubber = Scrubber::new(&header(), &token, true);
        let (out, found) = scrub(&scrubber, &format!("[{token}] [{token}]"));
        assert_eq!(out, "[[redacted]] [[redacted]]");
        assert_eq!(found.counts().get(VALUE), Some(&2));
        assert_eq!(found.counts().get("github_token"), None);

        let cut = "key: -----BEGIN PRIVATE KEY-----\nAAAA\nBBBB";
        assert_eq!(scrub(&scrubber, cut).0, "key: [redacted]");
        let raw = b"\xff\xfe-----BEGIN EC PRIVATE KEY-----\x00\x01-----END EC PRIVATE KEY-----\xff";
        let mut found = Redactions::default();
        let out = scrubber.scrub(raw, &mut found).expect("binary body");
        assert_eq!(out, b"\xff\xfe[redacted]\xff");
    }

    #[test]
    fn nothing_matched_returns_none() {
        let scrubber = Scrubber::new(&header(), "unrelated-value", true);
        let mut found = Redactions::default();
        assert!(scrubber.scrub(b"plain text", &mut found).is_none());
        assert_eq!(found.total(), 0);
    }

    /// Bodies built to make a naive search slow finish fast: the work is
    /// linear in the 1 MiB the proxy reads.
    #[test]
    fn a_hostile_body_of_the_largest_size_is_linear() {
        const MIB: usize = 1024 * 1024;
        let value = format!("{}b", "a".repeat(4095));
        let scrubber = Scrubber::new(&Placement::Basic { user: "a".into() }, &value, true);
        let bodies = [
            vec![b'a'; MIB],
            b"ghp_".repeat(MIB / 4),
            b"-----BEGIN PRIVATE KEY-----".repeat(MIB / 27),
            b"eyJaaaaaaaaa.".repeat(MIB / 13),
            b"%41".repeat(MIB / 3),
        ];
        let start = Instant::now();
        for body in &bodies {
            let mut found = Redactions::default();
            let _ = scrubber.scrub(body, &mut found);
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn every_pattern_compiles() {
        assert_eq!(COMPILED.len(), PATTERNS.len());
    }
}
