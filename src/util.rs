//! Small helpers: time formatting, text cleaning, fingerprints, random tokens.

use std::time::{SystemTime, UNIX_EPOCH};

use ap_client::IdentityFingerprint;
use rand::RngCore;

/// Seconds since the Unix epoch (0 if the clock is before 1970).
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a Unix time.
pub fn rfc3339(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// `HH:MM UTC` for a Unix time, for pushes and the page.
pub fn hhmm_utc(unix: u64) -> String {
    let secs = unix % 86_400;
    format!("{:02}:{:02} UTC", secs / 3600, (secs % 3600) / 60)
}

// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Controls, line separators and invisible formatting that can change how
/// surrounding text is displayed (including bidirectional overrides).
pub(crate) fn is_display_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// Untrusted text made safe for one line of a push, the page or the audit log:
/// display controls become spaces, whitespace runs collapse, and the result
/// is cut to `max_chars`.
pub fn clean_text(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut last_space = true;
    for c in s.chars() {
        let c = if is_display_control(c) || c.is_whitespace() {
            ' '
        } else {
            c
        };
        if c == ' ' {
            if last_space {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        if count == max_chars {
            out.push('…');
            break;
        }
        out.push(c);
        count += 1;
    }
    out.trim_end().to_string()
}

/// Full fingerprint, 64 lowercase hex characters (as `aac connections list` shows it).
pub fn fp_hex(fp: &IdentityFingerprint) -> String {
    hex::encode(fp.0)
}

/// First 16 hex characters, for pushes and the journal.
pub fn fp_short(fp: &IdentityFingerprint) -> String {
    let mut s = fp_hex(fp);
    s.truncate(16);
    s
}

/// Full fingerprint in four groups of 16 separated by `:`. The audit log uses
/// this form so it never holds a bare 64-hex run (the no-secrets check greps
/// for those).
pub fn fp_grouped(fp: &IdentityFingerprint) -> String {
    let h = fp_hex(fp);
    let mut out = String::with_capacity(67);
    for (i, c) in h.chars().enumerate() {
        if i > 0 && i % 16 == 0 {
            out.push(':');
        }
        out.push(c);
    }
    out
}

/// Parse a 64-hex fingerprint as the page posts it.
pub fn parse_fp(s: &str) -> Option<IdentityFingerprint> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    IdentityFingerprint::from_hex(&s.to_ascii_lowercase()).ok()
}

/// Random lowercase hex from the OS generator.
pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Replace runs of 32 or more hex characters with their first 16 and `…`.
/// Error text from the SDK can carry full fingerprints; this keeps the journal
/// free of long hex runs.
pub fn scrub_hex_runs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 32 {
            out.push_str(&run[..16]);
            out.push('…');
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// Constant-time byte comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_797_033_600), "2026-12-12T00:00:00Z");
        assert_eq!(rfc3339(1_797_033_600 + 3_723), "2026-12-12T01:02:03Z");
    }

    #[test]
    fn clean_text_replaces_invisible_formatting_and_bidi_controls() {
        for ch in [
            '\u{061c}', '\u{200b}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
            '\u{feff}',
        ] {
            assert_eq!(clean_text(&format!("a{ch}b"), 10), "a b");
        }
        assert_eq!(clean_text("a\u{202e} \u{2066}b", 10), "a b");
    }

    #[test]
    fn clean_text_strips_controls_and_truncates() {
        assert_eq!(clean_text("  a\nb\t\tc\u{7}  ", 50), "a b c");
        assert_eq!(clean_text("abcdef", 3), "abc…");
        assert_eq!(clean_text("", 3), "");
    }

    #[test]
    fn fingerprint_forms() {
        let fp = IdentityFingerprint([0xab; 32]);
        assert_eq!(fp_hex(&fp).len(), 64);
        assert_eq!(fp_short(&fp), "abababababababab");
        let g = fp_grouped(&fp);
        assert_eq!(g.len(), 67);
        assert_eq!(g.split(':').count(), 4);
        assert_eq!(parse_fp(&fp_hex(&fp)), Some(fp));
        assert_eq!(parse_fp(&fp_hex(&fp).to_uppercase()), Some(fp));
        assert_eq!(parse_fp("abc"), None);
        assert_eq!(parse_fp(&"g".repeat(64)), None);
    }

    #[test]
    fn scrub_hex_runs_shortens_long_runs_only() {
        let fp = "ab".repeat(32);
        assert_eq!(
            scrub_hex_runs(&format!("x IdentityFingerprint({fp}) y")),
            "x IdentityFingerprint(abababababababab…) y"
        );
        assert_eq!(
            scrub_hex_runs("psk_id 0123456789abcdef"),
            "psk_id 0123456789abcdef"
        );
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
