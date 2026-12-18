//! Takes the injected value, and well-known token formats, out of an
//! upstream response before the agent reads it.
//!
//! The agent never holds a service's credential, so a service that echoes
//! it back (a debug route that returns the request headers, a redirect that
//! keeps the query, an error page that quotes the URL) must not undo that.
//! The proxy reads the whole response, at most 1 MiB, before it writes a
//! byte. Search the original and up to three successively decoded views.
//! Map hits back to the original bytes; never re-encode unrelated text.
//!
//! This guards against an echo. A value the upstream changes in any other
//! way (hashes, splits, reverses, compresses, or returns in pieces) is not
//! found.

mod decode;

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use regex::bytes::{Regex, RegexBuilder};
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

// Each alternative has one capture. Its index identifies the audit kind
// without running the patterns a second time on every hit. HTTP libraries
// fold header names, so case-sensitive prefixes cannot be used there.
fn compile(header_name: bool) -> Regex {
    let pattern = PATTERNS
        .iter()
        .map(|(_, p)| format!("({p})"))
        .collect::<Vec<_>>()
        .join("|");
    RegexBuilder::new(&pattern)
        .unicode(false)
        .case_insensitive(header_name)
        .build()
        .expect("built-in patterns")
}

static TOKENS: LazyLock<Regex> = LazyLock::new(|| compile(false));
static NAME_TOKENS: LazyLock<Regex> = LazyLock::new(|| compile(true));

pub(super) fn contains_token(text: &str) -> bool {
    NAME_TOKENS.is_match(text.as_bytes())
}

/// The names of the token formats, for the docs and the tests.
#[cfg(test)]
pub(crate) fn pattern_names() -> Vec<&'static str> {
    PATTERNS.iter().map(|(name, _)| *name).collect()
}

/// Audit metadata only. Neither matched text nor an upstream-provided
/// string can be stored as a header name here.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Redactions {
    counts: BTreeMap<&'static str, usize>,
    pub(super) headers: Vec<&'static str>,
    pub(super) other_headers: usize,
    pub(super) dropped_headers: usize,
}

impl Redactions {
    fn count(&mut self, kind: u8) {
        let label = if kind == 0 {
            VALUE
        } else {
            PATTERNS[kind as usize - 1].0
        };
        *self.counts.entry(label).or_default() += 1;
    }

    /// Only log constants, even if an unfamiliar encoding passed the name scan.
    pub fn changed_header(&mut self, name: &str) {
        use http::header;
        static AUDIT_NAMES: &[header::HeaderName] = &[
            header::LOCATION,
            header::CONTENT_LOCATION,
            header::LINK,
            header::REFRESH,
            header::WWW_AUTHENTICATE,
        ];
        if let Some(known) = AUDIT_NAMES.iter().find(|h| h.as_str() == name) {
            self.headers.push(known.as_str());
        } else {
            self.other_headers += 1;
        }
    }

    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }

    pub fn counts(&self) -> &BTreeMap<&'static str, usize> {
        &self.counts
    }
}

/// One mark per original byte, allocated only on a hit. Even a dense body
/// matching in every layer doesn't need a list of all hits or a sort.
/// Kind zero is the value; other kinds are capture indices in TOKENS.
#[derive(Clone, Copy, Default)]
enum Mark {
    #[default]
    Clear,
    Start(u8),
    Inside(u8),
}

#[derive(Default)]
struct Hits {
    offsets: Vec<decode::Offsets>,
    marks: Vec<Mark>,
    len: usize,
}

impl Hits {
    fn record(&mut self, mut range: Range<usize>, kind: u8) {
        for offsets in self.offsets.iter().rev() {
            range = offsets.original(range);
        }
        if self.marks.is_empty() {
            self.marks.resize(self.len, Mark::Clear);
        }
        // A byte continues a match if *any* match spans the boundary
        // before it. Adjacent but non-overlapping matches stay separate.
        for (i, mark) in self.marks[range].iter_mut().enumerate() {
            let k = match *mark {
                Mark::Clear => kind,
                Mark::Start(old) | Mark::Inside(old) => old.min(kind),
            };
            *mark = if i == 0 && !matches!(mark, Mark::Inside(_)) {
                Mark::Start(k)
            } else {
                Mark::Inside(k)
            };
        }
    }

    fn replace(self, text: &[u8], found: &mut Redactions) -> Option<Vec<u8>> {
        if self.marks.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(text.len());
        let mut at = 0;
        while at < text.len() {
            if let Mark::Start(mut kind) = self.marks[at] {
                at += 1;
                while let Some(&Mark::Inside(k)) = self.marks.get(at) {
                    kind = kind.min(k);
                    at += 1;
                }
                found.count(kind);
                out.extend_from_slice(REDACTED.as_bytes());
            } else {
                out.push(text[at]);
                at += 1;
            }
        }
        Some(out)
    }
}

/// The searches for one upstream response.
pub(crate) struct Scrubber {
    folded: Vec<Zeroizing<Vec<u8>>>,
    form_spaces: bool,
    utf16: Vec<Zeroizing<Vec<u8>>>,
    base64: Vec<Zeroizing<Vec<u8>>>,
    patterns: bool,
}

impl Scrubber {
    pub fn new(placement: &Placement, value: &str, patterns: bool) -> Self {
        let mut this = Self::issued(patterns);
        this.form_spaces = value.contains(' ');
        this.add(value);
        if let Placement::Basic { user } = placement {
            this.add_basic(user, value);
        }
        this
    }

    pub(super) fn issued(patterns: bool) -> Self {
        Self {
            folded: vec![],
            form_spaces: false,
            utf16: vec![],
            base64: vec![],
            patterns,
        }
    }

    pub(super) fn add_basic(&mut self, user: &str, password: &str) {
        let pair = Zeroizing::new(format!("{user}:{password}"));
        self.add_base64(pair.as_bytes(), 0..(pair.len() * 8).div_ceil(6));
    }

    pub(super) fn add(&mut self, value: &str) {
        if value.len() >= MIN_VALUE_LEN {
            let lower = self.fold(value.as_bytes());
            // Credential values are visible ASCII, one UTF-16 unit per byte.
            for zero_first in [false, true] {
                let mut wide = Zeroizing::new(Vec::with_capacity(2 * lower.len()));
                for &b in lower.iter() {
                    wide.extend(if zero_first { [0, b] } else { [b, 0] });
                }
                self.utf16.push(wide);
            }
            self.folded.push(lower);
            for prefix in 0..3 {
                // Only complete six-bit groups are independent of the bytes
                // surrounding the value in an arbitrary base64 blob.
                let mut bytes = Zeroizing::new(Vec::with_capacity(prefix + value.len()));
                bytes.resize(prefix, 0);
                bytes.extend_from_slice(value.as_bytes());
                self.add_base64(&bytes, (prefix * 8).div_ceil(6)..bytes.len() * 8 / 6);
            }
        }
    }

    // A form can mix `+` and `%20` in the same value. Fold spaces to
    // `+` on both sides of the value search, never in the decoded view
    // used for case-sensitive tokens and base64.
    fn fold(&self, bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut lower = Zeroizing::new(bytes.to_ascii_lowercase());
        if self.form_spaces {
            for byte in lower.iter_mut() {
                if *byte == b' ' {
                    *byte = b'+';
                }
            }
        }
        lower
    }

    fn add_base64(&mut self, bytes: &[u8], range: Range<usize>) {
        for engine in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
            let encoded = Zeroizing::new(engine.encode(bytes));
            let needle = &encoded.as_bytes()[range.clone()];
            if !self.base64.iter().any(|n| n.as_slice() == needle) {
                self.base64.push(Zeroizing::new(needle.to_vec()));
            }
        }
    }

    pub fn drop_header(&self, name: &str, found: &mut Redactions) -> bool {
        let hits = self.search(name.as_bytes(), true);
        // Count a dropped field once, preferring the injected value.
        let kind = hits
            .marks
            .iter()
            .filter_map(|mark| match mark {
                Mark::Clear => None,
                Mark::Start(k) | Mark::Inside(k) => Some(*k),
            })
            .min();
        if let Some(k) = kind {
            found.count(k);
            found.dropped_headers += 1;
        }
        kind.is_some()
    }

    pub fn scrub(&self, text: &[u8], found: &mut Redactions) -> Option<Vec<u8>> {
        self.search(text, false).replace(text, found)
    }

    fn search(&self, text: &[u8], name: bool) -> Hits {
        let mut hits = Hits {
            len: text.len(),
            ..Hits::default()
        };
        self.scan(text, name, &mut hits);
        let mut view = text;
        let mut decoded;
        for _ in 0..3 {
            let Some((next, offsets)) = decode::layer(view) else {
                break;
            };
            hits.offsets.push(offsets);
            decoded = next;
            view = &decoded;
            self.scan(view, name, &mut hits);
        }
        hits.offsets.clear();
        hits
    }

    fn scan(&self, text: &[u8], name: bool, hits: &mut Hits) {
        let lower = self.fold(text);
        let wide = if hits.offsets.is_empty() {
            self.utf16.as_slice()
        } else {
            &[]
        };
        for needle in self.folded.iter().chain(wide) {
            for at in memchr::memmem::find_iter(&lower, needle.as_slice()) {
                hits.record(at..at + needle.len(), 0);
            }
        }
        for needle in &self.base64 {
            if name {
                base64_runs(&lower, &Zeroizing::new(needle.to_ascii_lowercase()), hits);
            } else {
                base64_runs(text, needle, hits);
            }
        }
        // The token opt-out permits a service to issue tokens, not to
        // write them into the audit log through a header name.
        if name || self.patterns {
            let regex = if name { &NAME_TOKENS } else { &TOKENS };
            for captures in regex.captures_iter(text) {
                let (kind, m) = captures
                    .iter()
                    .enumerate()
                    .skip(1)
                    .find_map(|(i, m)| m.map(|m| (i, m)))
                    .expect("one format per alternative");
                hits.record(m.range(), kind as u8);
            }
        }
    }
}

/// Cover mixed edge bits without swallowing an unrelated alphanumeric run.
/// Advance by the needle, not the margin: another copy can start in it.
fn base64_runs(text: &[u8], needle: &[u8], hits: &mut Hits) {
    let digit = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
    let reverse = memchr::memmem::FinderRev::new(needle);
    for at in memchr::memmem::find_iter(text, needle) {
        // find_iter skips overlapping copies. The last such copy covers
        // all their tails. These windows span at most twice the input.
        let window = &text[at..text.len().min(at + 2 * needle.len() - 1)];
        let mut start = at;
        let mut end = at + reverse.rfind(window).unwrap_or(0) + needle.len();
        for _ in 0..4 {
            if start > 0 && digit(text[start - 1]) {
                start -= 1;
            }
            if end < text.len() && digit(text[end]) {
                end += 1;
            }
        }
        for _ in 0..2 {
            if text.get(end) == Some(&b'=') {
                end += 1;
            }
        }
        hits.record(start..end, 0);
    }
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
        let (out, _) = scrub(
            &spaced,
            "q=two+words+here&x=two%20words%20here&y=two+words%20here",
        );
        assert_eq!(out, "q=[redacted]&x=[redacted]&y=[redacted]");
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

    #[test]
    fn escaped_values_map_to_exact_original_ranges() {
        let s = Scrubber::new(&header(), "abcdefgh1234", false);
        for echo in [
            "%61bcdefgh1234",
            "&#97bcdefgh1234",
            "%26%2397bcdefgh1234",
            r"\u{61}bcdefgh1234",
            r"\u0061bcdefgh1234",
            r"%61b\u0063d&#101;f\x67h123&#x34;",
            "%2561bcdefgh1234",
            "%252561bcdefgh1234",
            "ABCDEFGH1234",
        ] {
            let (out, found) = scrub(&s, &format!("%41{echo}&quot;{echo}%42"));
            assert_eq!(out, "%41[redacted]&quot;[redacted]%42");
            assert_eq!(found.total(), 2);
        }
        let joined = Scrubber::new(&header(), "abcd_fjkl", false);
        assert_eq!(
            scrub(&joined, "<abcd&lowbar;%26fjlig;kl>").0,
            "<[redacted]>"
        );
        let named = Scrubber::new(&header(), "abc_def.12345", false);
        assert_eq!(
            scrub(&named, "<abc&lowbar;def&period;12345>").0,
            "<[redacted]>"
        );
        let mixed = Scrubber::new(&header(), "a/b:c+d&e", false);
        assert_eq!(scrub(&mixed, r"a%2fb%3Ac\x2bd&amp;e").0, REDACTED);
        let unchanged = r"%25252561bcdefgh1234 &#x110; %QQ \u12 &amp; \/ %20";
        assert_eq!(scrub(&s, unchanged).0, unchanged);
    }

    #[test]
    fn wide_values_and_padded_base64_are_removed() {
        let value = "a>?Bcdefgh1234";
        let s = Scrubber::new(&header(), value, false);
        for bytes in [u16::to_le_bytes, u16::to_be_bytes] {
            let wide = value.encode_utf16().flat_map(bytes).collect::<Vec<_>>();
            let mut found = Redactions::default();
            assert_eq!(
                s.scrub(&wide, &mut found).expect("UTF-16 match"),
                REDACTED.as_bytes()
            );
        }
        for n in 0..3 {
            for engine in [
                base64::engine::general_purpose::STANDARD,
                base64::engine::general_purpose::URL_SAFE,
            ] {
                let blob = engine.encode(format!("{}{value}", "x".repeat(n)));
                assert_eq!(
                    scrub(&s, &format!("before:{blob},after")).0,
                    "before:[redacted],after"
                );
                assert!(s.drop_header(
                    &blob.trim_end_matches('=').to_ascii_lowercase(),
                    &mut Redactions::default()
                ));
            }
        }
    }

    #[test]
    fn base64_edges_are_hidden_without_losing_distant_text() {
        let value = "abcdefgh1234";
        let s = Scrubber::new(&header(), value, false);
        for n in 0usize..3 {
            let before = "x".repeat(1536 + n);
            let after = "y".repeat(3072 - before.len() - value.len());
            let blob = STANDARD_NO_PAD.encode(format!("{before}{value}{after}"));
            assert_eq!(blob.len(), 4096);
            let first_bit = before.len() * 8;
            let last_bit = first_bit + value.len() * 8 - 1;
            let (out, found) = scrub(&s, &blob);
            assert_eq!(found.total(), 1);
            let (left, right) = out.split_once(REDACTED).expect("base64 match");
            assert!(blob.starts_with(left) && blob.ends_with(right));
            assert!((first_bit.div_ceil(6) - 4..=first_bit / 6).contains(&left.len()));
            assert!(
                (last_bit / 6 + 1..=(last_bit + 1) / 6 + 4).contains(&(blob.len() - right.len()))
            );
        }
        let encoded = STANDARD_NO_PAD.encode(value);
        assert_eq!(scrub(&s, &format!("{encoded}x{encoded}")).0, REDACTED);
    }

    #[test]
    fn encoded_tokens_and_case_folded_names_are_checked() {
        let s = Scrubber::new(&header(), "unrelated-value", true);
        let token = format!("ghp%5F{}", "Ab3x".repeat(9));
        let (out, counts) = scrub(&s, &format!("<{token}>"));
        assert_eq!(out, "<[redacted]>");
        assert_eq!(counts.counts()["github_token"], 1);
        let key = format!("x-aiza{}", "a".repeat(35));
        assert!(s.drop_header(&key, &mut Redactions::default()));
        assert_eq!(scrub(&s, &key).0, key);
        let off = Scrubber::new(&header(), "unrelated-value", false);
        assert!(off.drop_header(&key, &mut Redactions::default()));
        assert_eq!(scrub(&off, &token).0, token);
    }

    #[test]
    fn bounded_work_on_hostile_bodies_of_the_largest_size() {
        const MIB: usize = 1024 * 1024;
        let value = format!("{}b", "a".repeat(4095));
        let scrubber = Scrubber::new(&Placement::Basic { user: "a".into() }, &value, true);
        let bodies = [
            vec![b'a'; MIB],
            b"ghp_".repeat(MIB / 4),
            b"-----BEGIN PRIVATE KEY-----".repeat(MIB / 27),
            b"eyJaaaaaaaaa.".repeat(MIB / 13),
            b"%41".repeat(MIB / 3),
            br"\u0041".repeat(MIB / 6),
            b"&#65;".repeat(MIB / 5),
            vec![b'&'; MIB],
            [b"&#".as_slice(), &vec![b'0'; MIB - 4], b"97"].concat(),
            b"%2541".repeat(MIB / 5),
        ];
        let start = Instant::now();
        for body in &bodies {
            let mut found = Redactions::default();
            let _ = scrubber.scrub(body, &mut found);
        }
        let dense = Scrubber::new(&header(), "aaaaaaaaa", true);
        let mut found = Redactions::default();
        let many = b"%61aaaaaaaa".repeat(MIB / 11);
        let _ = dense.scrub(&many, &mut found);
        assert_eq!(found.total(), MIB / 11);
        let blob = b"YWFh".repeat(MIB / 4);
        assert_eq!(
            dense.scrub(&blob, &mut found).expect("base64 match"),
            REDACTED.as_bytes()
        );
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn every_pattern_compiles() {
        assert_eq!(TOKENS.captures_len(), PATTERNS.len() + 1);
        assert_eq!(NAME_TOKENS.captures_len(), PATTERNS.len() + 1);
    }
}
