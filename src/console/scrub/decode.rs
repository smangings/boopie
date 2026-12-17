//! Decode one layer at a time without ever changing the response itself.

use std::ops::Range;

use zeroize::Zeroizing;

/// One checkpoint per removed byte, at the decoded byte that consumed it.
/// For example `%41b` records [0, 0], so the boundary after `A` maps to 3.
/// Across all layers there can be no more entries than original bytes.
#[derive(Default)]
pub(super) struct Offsets {
    removed: Vec<u32>,
    // Boundaries between two bytes that came from a single reference.
    joined: Vec<u32>,
}

impl Offsets {
    fn source(&self, boundary: usize) -> usize {
        boundary + self.removed.partition_point(|&at| (at as usize) < boundary)
    }

    pub(super) fn original(&self, mut range: Range<usize>) -> Range<usize> {
        // Even a match touching just one half must remove the entire entity.
        if self.joined.binary_search(&(range.start as u32)).is_ok() {
            range.start -= 1;
        }
        if self.joined.binary_search(&(range.end as u32)).is_ok() {
            range.end += 1;
        }
        self.source(range.start)..self.source(range.end)
    }
}

pub(super) fn layer(input: &[u8]) -> Option<(Zeroizing<Vec<u8>>, Offsets)> {
    let mut out = Zeroizing::new(Vec::new());
    let mut offsets = Offsets::default();
    let mut from = 0;
    let mut search = 0;
    while let Some(next) = memchr::memchr3(b'%', b'\\', b'&', &input[search..]) {
        let at = search + next;
        // The only HTML name expanding to multiple printable ASCII bytes.
        let ligature = input[at..].starts_with(b"&fjlig;");
        let (byte, len) = if ligature {
            (b'f', b"&fjlig;".len())
        } else if let Some(single) = escape(&input[at..]) {
            single
        } else {
            search = at + 1;
            continue;
        };
        if from == 0 {
            out.reserve_exact(input.len());
        }
        out.extend_from_slice(&input[from..at]);
        // Bodies are limited to 1 MiB and headers are smaller still.
        let removed = len - 1 - usize::from(ligature);
        offsets
            .removed
            .extend(std::iter::repeat_n(out.len() as u32, removed));
        out.push(byte);
        if ligature {
            offsets.joined.push(out.len() as u32);
            out.push(b'j');
        }
        from = at + len;
        search = from;
    }
    if from == 0 {
        return None;
    }
    out.extend_from_slice(&input[from..]);
    Some((out, offsets))
}

fn hex(digits: &[u8]) -> Option<u8> {
    digits.iter().try_fold(0u8, |n, &b| {
        let digit = char::from(b).to_digit(16)? as u8;
        n.checked_mul(16)?.checked_add(digit)
    })
}

/// Malformed escapes and literal `+` (also part of base64) stay unchanged.
fn escape(s: &[u8]) -> Option<(u8, usize)> {
    match s {
        [b'%', digits @ ..] => Some((hex(digits.get(..2)?)?, 3)),
        [b'\\', b'u', b'{', rest @ ..] => {
            let len = rest.iter().take(7).position(|&b| b == b'}')?;
            if len == 0 {
                return None;
            }
            Some((hex(&rest[..len]).filter(|&n| n <= 0x7e)?, len + 4))
        }
        [b'\\', b'u', digits @ ..] => Some((hex(digits.get(..4)?).filter(|&n| n <= 0x7e)?, 6)),
        [b'\\', b'x', digits @ ..] => Some((hex(digits.get(..2)?).filter(|&n| n <= 0x7e)?, 4)),
        [b'\\', byte @ (b'/' | b'"' | b'\\' | b'\''), ..] => Some((*byte, 2)),
        [b'&', b'#', ..] => {
            let (mut i, radix) = if matches!(s.get(2), Some(b'x' | b'X')) {
                (3, 16)
            } else {
                (2, 10)
            };
            let start = i;
            let mut n = 0u8;
            while let Some(digit) = s.get(i).and_then(|&b| char::from(b).to_digit(radix)) {
                n = n.checked_mul(radix as u8)?.checked_add(digit as u8)?;
                i += 1;
            }
            // HTML consumes the entire digit run even without a semicolon.
            let len = i + usize::from(s.get(i) == Some(&b';'));
            (i > start && n <= 0x7e).then_some((n, len))
        }
        [b'&', name @ ..] => html_name(name),
        _ => None,
    }
}

/// HTML names for single printable ASCII bytes. Only these eight legacy
/// spellings may omit the semicolon. Always consume it when present.
fn html_name(name: &[u8]) -> Option<(u8, usize)> {
    const LEGACY: &[(&[u8], u8)] = &[
        (b"amp", b'&'),
        (b"AMP", b'&'),
        (b"lt", b'<'),
        (b"LT", b'<'),
        (b"gt", b'>'),
        (b"GT", b'>'),
        (b"quot", b'"'),
        (b"QUOT", b'"'),
    ];
    for &(prefix, byte) in LEGACY {
        if let Some(rest) = name.strip_prefix(prefix) {
            return Some((byte, 1 + prefix.len() + usize::from(rest.starts_with(b";"))));
        }
    }
    // Bound unsuccessful searches as well, e.g. a body of ampersands.
    let end = name.iter().take(17).position(|&b| b == b';')?;
    let byte = match &name[..end] {
        b"excl" => b'!',
        b"num" => b'#',
        b"dollar" => b'$',
        b"percnt" => b'%',
        b"apos" => b'\'',
        b"lpar" => b'(',
        b"rpar" => b')',
        b"ast" | b"midast" => b'*',
        b"plus" => b'+',
        b"comma" => b',',
        b"period" => b'.',
        b"sol" => b'/',
        b"colon" => b':',
        b"semi" => b';',
        b"equals" => b'=',
        b"quest" => b'?',
        b"commat" => b'@',
        b"lsqb" | b"lbrack" => b'[',
        b"bsol" => b'\\',
        b"rsqb" | b"rbrack" => b']',
        b"Hat" => b'^',
        b"lowbar" | b"UnderBar" => b'_',
        b"grave" | b"DiacriticalGrave" => b'`',
        b"lcub" | b"lbrace" => b'{',
        b"verbar" | b"vert" | b"VerticalLine" => b'|',
        b"rcub" | b"rbrace" => b'}',
        _ => return None,
    };
    Some((byte, end + 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(input: &str, expected: u8) {
        let text = format!("x{input}!");
        let (view, offsets) = layer(text.as_bytes()).expect("decoded escape");
        assert_eq!(view.as_slice(), &[b'x', expected, b'!'], "{input}");
        assert_eq!(offsets.original(1..2), 1..input.len() + 1);
    }

    #[test]
    fn either_half_of_an_html_ligature_maps_to_the_whole_entity() {
        let (view, offsets) = layer(b"x&fjlig;%41").expect("decoded name");
        assert_eq!(view.as_slice(), b"xfjA");
        for range in [1..2, 1..3, 2..3] {
            assert_eq!(offsets.original(range), 1..8);
        }
        assert_eq!(offsets.original(3..4), 8..11);
    }

    #[test]
    fn numeric_references_are_greedy_and_do_not_require_a_semicolon() {
        for input in [
            "&#97",
            "&#97;",
            "&#x61",
            "&#X61",
            "&#00000000097",
            "&#x000000061",
            r"\u{61}",
            r"\u{000061}",
        ] {
            check(input, b'a');
            assert_eq!(escape(input.as_bytes()), Some((b'a', input.len())));
        }
        check(r"\u{a}", 10);
        for input in [
            "&#",
            "&#;",
            "&#x",
            "&#971234",
            "&#x61b",
            "&#127;",
            "&#256;",
            r"\u{}",
            r"\u{0000061}",
            r"\u{7f}",
            r"\u{61",
        ] {
            assert!(layer(input.as_bytes()).is_none(), "{input}");
        }
    }

    #[test]
    fn printable_html_names_use_the_longest_valid_spelling() {
        for (names, bytes) in [
            ("amp AMP lt LT gt GT quot QUOT", "&&<<>>\"\""),
            (
                "excl num dollar percnt apos lpar rpar ast midast plus comma period sol",
                "!#$%'()**+,./",
            ),
            (
                "colon semi equals quest commat lsqb lbrack bsol rsqb rbrack Hat",
                ":;=?@[[\\]]^",
            ),
            (
                "lowbar UnderBar grave DiacriticalGrave lcub lbrace verbar vert VerticalLine rcub rbrace",
                "__``{{|||}}",
            ),
        ] {
            assert_eq!(names.split_whitespace().count(), bytes.len());
            for (name, byte) in names.split_whitespace().zip(bytes.bytes()) {
                check(&format!("&{name};"), byte);
                if matches!(byte, b'&' | b'<' | b'>' | b'"') {
                    check(&format!("&{name}"), byte);
                } else {
                    assert!(layer(format!("&{name}").as_bytes()).is_none());
                }
            }
        }
        assert!(layer(b"&Amp;&underbar;&unknown;").is_none());
    }
}
