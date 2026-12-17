//! Lossy URL display for records and notifications only. Never use this
//! representation for matching, forwarding, or an approval decision.

/// Hide whole opaque runs, including any prefix or padding. Session tokens
/// are 64 hex characters: even a token other than the one presented is
/// covered, without storing authentication data alongside pending calls.
pub(super) fn redact_url_text(text: &str) -> String {
    let separator = |c: char| {
        !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.' | '~' | '+' | '=' | '%')
    };
    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    for (end, delimiter) in text.match_indices(separator).chain([(text.len(), "")]) {
        let run = &text[start..end];
        if run.len() >= 32 && looks_secret(run) {
            out.push_str("[redacted]");
        } else {
            out.push_str(run);
        }
        out.push_str(delimiter);
        start = end + delimiter.len();
    }
    out
}

fn looks_secret(run: &str) -> bool {
    // Check hex substrings too: a prefix like `key=` must not expose an
    // all-letter hex key, or a suffix like `.json` an all-digit one.
    run.split(|c: char| !c.is_ascii_hexdigit())
        .any(|hex| hex.len() >= 32)
        || (run.bytes().any(|b| b.is_ascii_alphabetic()) && run.bytes().any(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_paths_and_short_runs_are_unchanged() {
        for text in [
            "/v1/items/123",
            "/v1/users/operator",
            "q=1&sort=new",
            &"word".repeat(12),
            &"a".repeat(31),
        ] {
            assert_eq!(redact_url_text(text), text);
        }
    }

    #[test]
    fn opaque_values_are_removed_without_a_prefix() {
        for value in [
            "A".repeat(32),
            "0".repeat(32),
            "x9".repeat(16),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature".into(),
            "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37".into(),
            format!("prefix-{}~_+%3D=", "x9".repeat(16)),
        ] {
            assert_eq!(
                redact_url_text(&format!("/v1/{value}/items")),
                "/v1/[redacted]/items"
            );
            assert_eq!(
                redact_url_text(&format!("key={value}&q=1")),
                "[redacted]&q=1"
            );
        }
    }
}
