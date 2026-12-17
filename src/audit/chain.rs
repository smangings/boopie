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

pub(super) const MAX_HELD: usize = 8;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Head {
    pub seq: u64,
    pub hash: String,
}

pub(super) fn digest(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
}

fn valid_digest(s: &str) -> bool {
    s.len() == 43 && URL_SAFE_NO_PAD.decode(s).is_ok_and(|v| v.len() == 32)
}

pub(super) struct Record {
    pub seq: u64,
    pub prev: String,
    pub event: String,
    pub unix: u64,
    why: String,
    recovery: Option<Recovery>,
}

#[derive(Deserialize)]
struct Recovery {
    torn: Vec<String>,
    failed: u64,
}

enum Entry {
    Chained(Record),
    Legacy,
    Invalid,
}

fn parse(bytes: &[u8]) -> Entry {
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return Entry::Invalid;
    };
    let (Some(event), Some(unix)) = (v["event"].as_str(), v["unix"].as_u64()) else {
        return Entry::Invalid;
    };
    if v.get("seq").is_none()
        && v.get("prev").is_none()
        && !matches!(event, "chain_start" | "chain_resume")
    {
        return Entry::Legacy;
    }
    let (Some(seq), Some(prev)) = (v["seq"].as_u64(), v["prev"].as_str()) else {
        return Entry::Invalid;
    };
    if seq == 0 || event.is_empty() || !valid_digest(prev) {
        return Entry::Invalid;
    }
    Entry::Chained(Record {
        seq,
        prev: prev.into(),
        event: event.into(),
        unix,
        why: v["why"].as_str().unwrap_or_default().to_owned(),
        recovery: if event == "chain_resume" {
            serde_json::from_value(v).ok()
        } else {
            None
        },
    })
}

/// Strip only LF. Drain even an oversized, corrupt line with bounded memory
/// so it cannot stop shipping the rest of the evidence.
#[derive(Default)]
pub(super) struct Raw {
    pub bytes: Vec<u8>,
    oversized: Option<String>,
    terminated: bool,
}

impl Raw {
    pub fn read(&mut self, reader: &mut impl BufRead) -> io::Result<u64> {
        self.bytes.clear();
        self.oversized = None;
        let mut total = 0;
        let mut hash = Sha256::new();
        loop {
            let n = reader
                .take(MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut self.bytes)?;
            total += n as u64;
            self.terminated = self.bytes.last() == Some(&b'\n');
            if self.terminated {
                self.bytes.pop();
            }
            if total <= MAX_LINE as u64 + u64::from(self.terminated) {
                return Ok(total);
            }
            hash.update(&self.bytes);
            self.bytes.clear();
            if self.terminated || n == 0 {
                self.oversized = Some(URL_SAFE_NO_PAD.encode(hash.finalize()));
                return Ok(total);
            }
        }
    }

    pub fn hash(&self) -> String {
        self.oversized
            .clone()
            .unwrap_or_else(|| digest(&self.bytes))
    }

    pub fn head(&self) -> Option<Head> {
        let Entry::Chained(record) = parse(&self.bytes) else {
            return None;
        };
        Some(Head {
            seq: record.seq,
            hash: self.hash(),
        })
    }
}

pub(super) enum Repair {
    Start(&'static str),
    Resume(&'static str, Vec<String>),
}

impl Repair {
    pub fn fields(&self, failed: u64) -> (&'static str, Value) {
        match self {
            Self::Start(why) => ("chain_start", serde_json::json!({"why":why})),
            Self::Resume(why, torn) => (
                "chain_resume",
                serde_json::json!({"why":why,"torn":torn,"failed":failed}),
            ),
        }
    }
}

/// Visit newer files first, keeping the bounded suffix across rotations.
pub(super) fn resume(dir: &Path) -> io::Result<(Head, Option<Repair>)> {
    let mut newer = Vec::new();
    let mut legacy = None;
    for i in 0..=KEEP {
        let path = dir.join(log_name(i));
        let file = match regular(&path, false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        let mut reader = BufReader::new(file);
        let mut raw = Raw::default();
        let mut last = None;
        let mut local_legacy = None;
        let mut tail = Vec::new();
        while raw.read(&mut reader)? != 0 {
            match parse(&raw.bytes) {
                Entry::Chained(r) => {
                    tail.clear();
                    last = Some(Head {
                        seq: r.seq,
                        hash: raw.hash(),
                    });
                }
                entry => {
                    if matches!(entry, Entry::Legacy) {
                        local_legacy = Some(raw.hash());
                    }
                    if tail.len() <= MAX_HELD {
                        tail.push(raw.hash());
                    }
                }
            }
            if !raw.terminated {
                regular(&path, true)?.write_all(b"\n")?;
                break;
            }
        }
        tail.extend(newer);
        tail.truncate(MAX_HELD + 1);
        if let Some(head) = last {
            let repair = match tail.len() {
                0 => None,
                1..=MAX_HELD => Some(Repair::Resume("torn_tail", tail)),
                _ => Some(Repair::Start("unlinked")),
            };
            return Ok((head, repair));
        }
        newer = tail;
        legacy = legacy.or(local_legacy);
    }
    let why = if legacy.is_some() {
        "upgrade"
    } else if newer.is_empty() {
        "new"
    } else {
        "unlinked"
    };
    Ok((
        Head {
            seq: 0,
            hash: legacy.unwrap_or_else(|| digest(b"")),
        },
        Some(Repair::Start(why)),
    ))
}

/// Both verification and delivery use this state machine. Non-records are
/// never accepted on the strength of a syntactic guess about a crash.
#[derive(Default)]
pub(super) struct Link {
    pub head: Option<Head>,
    pub held: Vec<String>,
    pub legacy: u64,
    pub torn: u64,
    failed: u64,
    foreign: u64,
}

pub(super) enum Step {
    Prefix,
    Hold,
    Record(Record),
    Break(&'static str, Option<Record>),
}

impl Link {
    pub fn anchored(head: Option<Head>) -> Self {
        Self {
            head,
            ..Self::default()
        }
    }

    pub fn feed(&mut self, raw: &Raw) -> Step {
        let record = match parse(&raw.bytes) {
            Entry::Chained(r) => r,
            entry if self.head.as_ref().is_none_or(|h| h.seq == 0) => {
                // Old writers could leave malformed fragments. Count the
                // entire prefix, but only a valid legacy line can anchor an
                // upgrade. Do not accept this prefix before any other root.
                self.legacy += 1;
                if matches!(entry, Entry::Legacy) {
                    self.head = Some(Head {
                        seq: 0,
                        hash: raw.hash(),
                    });
                }
                if self.held.len() < MAX_HELD {
                    self.held.push(raw.hash());
                }
                return Step::Prefix;
            }
            _ => {
                if self.held.len() == MAX_HELD {
                    return Step::Break("unvouched lines", None);
                }
                self.held.push(raw.hash());
                return if raw.oversized.is_some() {
                    Step::Break("oversized line", None)
                } else {
                    Step::Hold
                };
            }
        };
        if let Err(why) = self.check(&record) {
            return Step::Break(why, Some(record));
        }
        self.head = Some(Head {
            seq: record.seq,
            hash: raw.hash(),
        });
        self.held.clear();
        Step::Record(record)
    }

    fn check(&mut self, r: &Record) -> Result<(), &'static str> {
        let start = r.event == "chain_start";
        if self.legacy > 0 && self.head.as_ref().is_none_or(|h| h.seq == 0) {
            if !(start && r.why == "upgrade" && r.seq == 1) {
                return Err("unvouched prefix");
            }
            self.held.clear();
        }
        if let Some(head) = &self.head {
            if head.seq.checked_add(1) != Some(r.seq) {
                return Err("seq gap");
            }
            if head.hash != r.prev {
                return Err("prev mismatch");
            }
        }
        if start {
            match r.why.as_str() {
                "unlinked" => return Err("unlinked chain"),
                "new" if r.seq == 1 && self.legacy == 0 && r.prev == digest(b"") => (),
                "upgrade" if r.seq == 1 => (),
                _ => return Err("invalid chain start"),
            }
        } else if r.seq == 1 {
            return Err("missing chain start");
        }
        if r.event != "chain_resume" {
            return if self.held.is_empty() {
                Ok(())
            } else {
                Err("unvouched lines")
            };
        }
        let recovery = r.recovery.as_ref().ok_or("invalid resume")?;
        if recovery.torn.len() > MAX_HELD
            || !recovery.torn.iter().all(|s| valid_digest(s))
            || (!self.held.is_empty() && self.held != recovery.torn)
        {
            return Err("resume digest mismatch");
        }
        match r.why.as_str() {
            "shrunk" => return Err("file shrank"),
            "foreign" if !recovery.torn.is_empty() => self.foreign += 1,
            "write_error" if recovery.failed > 0 => (),
            "torn_tail" if !recovery.torn.is_empty() => (),
            _ => return Err("invalid resume"),
        }
        self.failed = self.failed.saturating_add(recovery.failed);
        self.torn += recovery.torn.len() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct Check {
    first: Option<u64>,
    link: Link,
    lines: u64,
    pending: Option<String>,
}

#[derive(Debug)]
pub(super) enum Failure {
    Io,
    Broken(String),
}

impl Check {
    pub(super) fn read(&mut self, name: &str, mut input: impl BufRead) -> Result<(), Failure> {
        let mut raw = Raw::default();
        for line in 1.. {
            if raw.read(&mut input).map_err(|_| Failure::Io)? == 0 {
                break;
            }
            self.lines += 1;
            let expected = self
                .link
                .head
                .as_ref()
                .map_or(1, |h| h.seq.saturating_add(1));
            match self.link.feed(&raw) {
                Step::Prefix => (),
                Step::Hold => {
                    self.pending
                        .get_or_insert_with(|| format!("{name}:{line}: seq {expected}"));
                }
                Step::Record(r) => {
                    self.first.get_or_insert(r.seq);
                    self.pending = None;
                }
                Step::Break(why, record) => {
                    let seq = record.map_or(expected, |r| r.seq);
                    let at = self
                        .pending
                        .take()
                        .unwrap_or_else(|| format!("{name}:{line}: seq {seq}"));
                    return Err(Failure::Broken(format!("{at}: {why}")));
                }
            }
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<String, Failure> {
        let link = self.link;
        let (Some(first), Some(head)) = (self.first, link.head) else {
            return Err(Failure::Broken(format!(
                "no chained records (legacy {})",
                link.legacy
            )));
        };
        if let Some(at) = self.pending {
            eprintln!("audit-verify: warning: {at}: unvouched tail");
        }
        if link.foreign > 0 {
            eprintln!("audit-verify: warning: foreign appends: {}", link.foreign);
        }
        Ok(format!(
            "lines {} seq {first}..{} head {} legacy {} torn {} failed {} unvouched_tail {}",
            self.lines,
            head.seq,
            head.hash,
            link.legacy,
            link.torn,
            link.failed,
            link.held.len()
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
