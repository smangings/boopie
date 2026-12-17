//! Decode one layer at a time without ever changing the response itself.

use zeroize::Zeroizing;

/// One checkpoint per removed byte, at the decoded byte that consumed it.
/// For example `%41b` records [0, 0], so the boundary after `A` maps to 3.
/// Across all layers there can be no more entries than original bytes.
#[derive(Default)]
pub(super) struct Offsets(Vec<u32>);

impl Offsets {
    pub(super) fn source(&self, boundary: usize) -> usize {
        boundary + self.0.partition_point(|&at| (at as usize) < boundary)
    }
}

pub(super) fn layer(input: &[u8]) -> Option<(Zeroizing<Vec<u8>>, Offsets)> {
    let mut out = Zeroizing::new(Vec::new());
    let mut offsets = Offsets::default();
    let mut from = 0;
    let mut search = 0;
    while let Some(next) = memchr::memchr3(b'%', b'\\', b'&', &input[search..]) {
        let at = search + next;
        let Some((byte, len)) = escape(&input[at..]) else {
            search = at + 1;
            continue;
        };
        if from == 0 {
            out.reserve_exact(input.len());
        }
        out.extend_from_slice(&input[from..at]);
        // Bodies are limited to 1 MiB and headers are smaller still.
        offsets
            .0
            .extend(std::iter::repeat_n(out.len() as u32, len - 1));
        out.push(byte);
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
            (i > start && n <= 0x7e && s.get(i) == Some(&b';')).then_some((n, i + 1))
        }
        [b'&', ..] if s.starts_with(b"&amp;") => Some((b'&', 5)),
        [b'&', ..] if s.starts_with(b"&lt;") => Some((b'<', 4)),
        [b'&', ..] if s.starts_with(b"&gt;") => Some((b'>', 4)),
        [b'&', ..] if s.starts_with(b"&quot;") => Some((b'"', 6)),
        [b'&', ..] if s.starts_with(b"&apos;") => Some((b'\'', 6)),
        _ => None,
    }
}
