//! Hash exact bytes, never a reserialization. The head must be compared with
//! an independent copy: the last record has no successor here to vouch for it.
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{KEEP, MAX_LINE, log_name, regular};

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Head {
    pub seq: u64,
    pub hash: String,
}

pub(super) fn digest(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
}

pub(super) struct Record {
    pub seq: u64,
    pub prev: String,
    pub event: String,
    pub unix: u64,
    pub start: Option<String>,
}

pub(super) enum Entry {
    Chained(Record),
    Legacy,
    Torn,
    Invalid,
}

pub(super) fn parse(bytes: &[u8]) -> Entry {
    let v: Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) if e.is_eof() && bytes.starts_with(b"{") => return Entry::Torn,
        Err(_) => return Entry::Invalid,
    };
    let (Some(event), Some(unix)) = (v["event"].as_str(), v["unix"].as_u64()) else {
        return Entry::Invalid;
    };
    if v.get("seq").is_none() && v.get("prev").is_none() && event != "chain_start" {
        return Entry::Legacy;
    }
    let (Some(seq), Some(prev)) = (v["seq"].as_u64(), v["prev"].as_str()) else {
        return Entry::Invalid;
    };
    if seq == 0 || event.is_empty() || !URL_SAFE_NO_PAD.decode(prev).is_ok_and(|v| v.len() == 32) {
        return Entry::Invalid;
    }
    let start = (event == "chain_start").then(|| v["why"].as_str().unwrap_or_default().to_owned());
    Entry::Chained(Record {
        seq,
        prev: prev.into(),
        event: event.into(),
        unix,
        start,
    })
}

// Keep memory bounded even if the input has no newlines. Preserve CRs: unlike
// BufRead::lines(), this strips only the delimiter used by the writer.
pub(super) fn next(reader: &mut impl BufRead, buf: &mut Vec<u8>) -> io::Result<usize> {
    buf.clear();
    let n = reader.take(MAX_LINE as u64 + 2).read_until(b'\n', buf)?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.len() > MAX_LINE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(n)
}

/// Only the newest file containing a good record is needed. A crash may have
/// left an empty current file, or a torn first write after rotation.
pub(super) fn resume(dir: &Path) -> io::Result<(Head, Option<&'static str>)> {
    let mut nonempty = false;
    for i in 0..=KEEP {
        let path = dir.join(log_name(i));
        let file = match regular(&path, false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        let mut reader = BufReader::new(file);
        let mut buf = Vec::new();
        let mut last = None;
        let mut legacy = None;
        loop {
            let n = next(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            nonempty = true;
            match parse(&buf) {
                Entry::Chained(r) => {
                    last = Some(Head {
                        seq: r.seq,
                        hash: digest(&buf),
                    })
                }
                Entry::Legacy => legacy = Some(digest(&buf)),
                _ => {}
            }
            if n == buf.len() {
                regular(&path, true)?.write_all(b"\n")?;
                break;
            }
        }
        if let Some(head) = last {
            return Ok((head, None));
        }
        if let Some(hash) = legacy {
            return Ok((Head { seq: 0, hash }, Some("upgrade")));
        }
    }
    Ok((
        Head {
            seq: 0,
            hash: digest(b""),
        },
        Some(if nonempty { "unlinked" } else { "new" }),
    ))
}

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct Check {
    first: Option<u64>,
    head: Option<Head>,
    lines: u64,
    legacy: u64,
    torn: u64,
    pending: Option<String>,
}

#[derive(Debug)]
pub(super) enum Failure {
    Io,
    Broken(String),
}

impl Check {
    pub(super) fn read(&mut self, name: &str, mut input: impl BufRead) -> Result<(), Failure> {
        let mut buf = Vec::new();
        for line in 1.. {
            let n = next(&mut input, &mut buf).map_err(|e| match e.kind() {
                io::ErrorKind::InvalidData => {
                    Failure::Broken(format!("{name}:{line}: oversized line"))
                }
                _ => Failure::Io,
            })?;
            if n == 0 {
                break;
            }
            self.lines += 1;
            let broken = |seq, why| Failure::Broken(format!("{name}:{line}: seq {seq}: {why}"));
            let expected = self.head.as_ref().map_or(1, |h| h.seq.saturating_add(1));
            let r = match parse(&buf) {
                Entry::Chained(r) => r,
                Entry::Legacy if self.first.is_none() => {
                    self.legacy += 1;
                    self.head = Some(Head {
                        seq: 0,
                        hash: digest(&buf),
                    });
                    continue;
                }
                Entry::Torn if self.first.is_some() && self.pending.is_none() => {
                    self.pending = Some(format!("{name}:{line}: seq {expected}: torn line"));
                    continue;
                }
                _ => return Err(broken(expected, "not JSON or invalid audit record")),
            };
            let problem = match (&self.head, r.start.as_deref()) {
                (_, Some("unlinked")) => Some("unlinked chain"),
                (Some(h), _) if h.seq.checked_add(1) != Some(r.seq) => Some("seq gap"),
                (Some(h), _) if h.hash != r.prev => Some("prev mismatch"),
                (Some(h), Some("upgrade")) if h.seq == 0 => None,
                (Some(h), None) if h.seq > 0 => None,
                (None, Some("new")) if r.seq == 1 && r.prev == digest(b"") => None,
                (None, Some("upgrade")) if r.seq == 1 => None,
                (None, None) if r.seq > 1 => None, // oldest retained record
                _ => Some("invalid chain start"),
            };
            if let Some(why) = problem {
                return Err(self
                    .pending
                    .take()
                    .map(Failure::Broken)
                    .unwrap_or_else(|| broken(r.seq, why)));
            }
            if self.pending.take().is_some() {
                self.torn += 1;
            }
            self.first.get_or_insert(r.seq);
            self.head = Some(Head {
                seq: r.seq,
                hash: digest(&buf),
            });
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<String, Failure> {
        if let Some(at) = self.pending {
            return Err(Failure::Broken(at));
        }
        let (Some(first), Some(head)) = (self.first, self.head) else {
            return Err(Failure::Broken(format!(
                "no chained records (legacy {})",
                self.legacy
            )));
        };
        Ok(format!(
            "lines {} seq {first}..{} head {} legacy {} torn {}",
            self.lines, head.seq, head.hash, self.legacy, self.torn
        ))
    }
}

fn verify(path: &Path) -> Result<String, Failure> {
    let mut check = Check::default();
    if path == Path::new("-") {
        check.read("stdin", io::stdin().lock())?;
    } else {
        for i in (0..=KEEP).rev() {
            let name = log_name(i);
            let file = match regular(&path.join(&name), false) {
                Err(e) if i != 0 && e.kind() == io::ErrorKind::NotFound => continue,
                result => result.map_err(|_| Failure::Io)?,
            };
            println!("{name}");
            check.read(&name, BufReader::new(file))?;
        }
    }
    check.finish()
}

/// Offline in either binary. Never print the input, including on parse errors.
pub fn verify_command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let dir = args.next().or_else(|| std::env::var_os("STATE_DIRECTORY"));
    let Some(dir) = dir.filter(|d| !d.is_empty() && args.next().is_none()) else {
        eprintln!("usage: audit-verify [DIR|-] (default STATE_DIRECTORY)");
        return ExitCode::from(2);
    };
    match verify(Path::new(&dir)) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(Failure::Broken(msg)) => {
            eprintln!("audit-verify: {msg}");
            ExitCode::FAILURE
        }
        Err(Failure::Io) => {
            eprintln!("audit-verify: cannot read audit log");
            ExitCode::from(2)
        }
    }
}
