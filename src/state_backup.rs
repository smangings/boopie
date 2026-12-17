//! Local state transfer only. Neither command loads credentials, starts a
//! service or walks a directory. Decode typed files, never copy arbitrary JSON.

use std::fs::File;
use std::io::{IsTerminal, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rustix::fs::{Mode, OFlags, openat};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::audit::AuditFile;
use crate::console::{self, sessions::SessionFile};
use crate::persist::backup::BrokerState;
use crate::safe_file::{self, ReadFile};
use crate::util::unix_now;

const VERSION: u32 = 1;
pub(crate) const BROKER_LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    #[serde(rename = "broker-state")]
    Broker,
    #[serde(rename = "console-state")]
    Console,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup<T> {
    kind: Role,
    version: u32,
    exported_unix: u64,
    state: T,
}

#[derive(Default)]
struct Options<'a> {
    dry_run: bool,
    sha256: Option<&'a str>,
}

enum Command<'a> {
    Export(Option<&'a str>),
    Import(&'a str, Options<'a>),
}

impl<'a> Command<'a> {
    fn parse(args: &[&'a str]) -> Option<Self> {
        match args {
            ["export"] => Some(Command::Export(None)),
            ["export", "--to", file] => Some(Command::Export(Some(file))),
            ["import", file, tail @ ..] if !file.starts_with('-') => {
                let mut opts = Options::default();
                let mut flags = tail.iter();
                while let Some(&flag) = flags.next() {
                    match flag {
                        "--dry-run" if !opts.dry_run => opts.dry_run = true,
                        "--sha256" if opts.sha256.is_none() => opts.sha256 = Some(flags.next()?),
                        _ => return None,
                    }
                }
                Some(Command::Import(file, opts))
            }
            _ => None,
        }
    }
}

impl Role {
    pub fn command(self, args: &[&str]) -> ExitCode {
        let Some(cmd) = Command::parse(args) else {
            eprintln!(
                "usage: state export [--to FILE] | state import FILE [--dry-run] [--sha256 HEX]"
            );
            return ExitCode::from(2);
        };
        match self.run(cmd) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("state: {e}");
                ExitCode::FAILURE
            }
        }
    }

    fn run(self, cmd: Command<'_>) -> Result<(), String> {
        let value = std::env::var("STATE_DIRECTORY").map_err(|_| "STATE_DIRECTORY is not set")?;
        let path = crate::socket::require_dir("STATE_DIRECTORY", &value)?;
        let dir = safe_file::open_dir(&path)?;
        safe_file::require_private_dir(&dir)?;
        match cmd {
            Command::Export(to) => {
                let bytes = self.export(&dir)?;
                match to {
                    Some(file) => create_backup(&absolute(file)?, &bytes)?,
                    None => {
                        let mut out = std::io::stdout().lock();
                        if out.is_terminal() {
                            return Err("redirect stdout or use --to FILE".into());
                        }
                        out.write_all(&bytes)
                            .and_then(|()| out.flush())
                            .map_err(|_| "cannot write backup")?;
                    }
                }
                eprintln!("sha256 {}", hex::encode(Sha256::digest(&bytes)));
                Ok(())
            }
            Command::Import(file, opts) => {
                let ReadFile::Bytes(bytes) = safe_file::read_path(&absolute(file)?, self.limit())?
                else {
                    return Err(
                        "expected a private, regular backup file within the size limit".into(),
                    );
                };
                let digest = hex::encode(Sha256::digest(&bytes));
                if opts.sha256.is_some_and(|s| !digest.eq_ignore_ascii_case(s)) {
                    return Err("SHA-256 mismatch".into());
                }
                let lock = match self {
                    Self::Broker => crate::broker::LOCK_FILE,
                    Self::Console => console::LOCK_FILE,
                };
                // Do not create a lock file on a dry run or validation failure.
                // If this is a new directory, validate again under the new lock
                // in case a writer started between the preview and the lock.
                let existing = path
                    .join(lock)
                    .try_exists()
                    .map_err(|_| "cannot check lock")?;
                if !existing && !opts.dry_run {
                    self.prepare(&dir, &bytes)?;
                }
                let _guard = (existing || !opts.dry_run)
                    .then(|| safe_file::lock_state(&path, lock))
                    .transpose()?;
                let (mut plan, exported) = self.prepare(&dir, &bytes)?;
                if opts.dry_run {
                    plan.summary["dry_run"] = json!(true);
                } else {
                    // Record the authorized attempt before changing access. Keep
                    // the audit log free of bare 64-hex strings and row data.
                    let grouped = (0..4)
                        .map(|i| &digest[i * 16..i * 16 + 16])
                        .collect::<Vec<_>>()
                        .join(":");
                    AuditFile::open(&path)?.write(
                        "state_import",
                        json!({
                            "kind": self, "exported_unix": exported, "sha256": grouped,
                            "counts": plan.summary,
                        }),
                    )?;
                    plan.commit(&dir)?;
                }
                writeln!(std::io::stdout().lock(), "{}", plan.summary)
                    .map_err(|_| "cannot write summary".into())
            }
        }
    }

    fn prepare(self, dir: &OwnedFd, bytes: &[u8]) -> Result<(Plan, u64), String> {
        match self {
            Self::Broker => {
                let backup = self.decode::<BrokerState>(bytes)?;
                Ok((backup.state.restore(dir)?, backup.exported_unix))
            }
            Self::Console => {
                let backup = self.decode::<SessionFile>(bytes)?;
                let config = std::env::var_os("BOOPIE_CONFIG").ok_or("BOOPIE_CONFIG is not set")?;
                let trust = console::TrustConfig::load(Path::new(&config))
                    .map_err(|_| "cannot load trust configuration")?;
                Ok((backup.state.restore(dir, &trust)?, backup.exported_unix))
            }
        }
    }

    fn limit(self) -> u64 {
        match self {
            Self::Broker => BROKER_LIMIT,
            Self::Console => 2 * 1024 * 1024,
        }
    }

    fn export(self, dir: &OwnedFd) -> Result<Vec<u8>, String> {
        let now = unix_now();
        let mut bytes = match self {
            Self::Broker => serde_json::to_vec(&Backup {
                kind: self,
                version: VERSION,
                exported_unix: now,
                state: BrokerState::snapshot(dir)?,
            }),
            Self::Console => serde_json::to_vec(&Backup {
                kind: self,
                version: VERSION,
                exported_unix: now,
                state: SessionFile::snapshot(dir)?,
            }),
        }
        .map_err(|_| "cannot encode backup")?;
        bytes.push(b'\n');
        if bytes.len() as u64 > self.limit() {
            return Err("backup exceeds size limit".into());
        }
        Ok(bytes)
    }

    fn decode<T: DeserializeOwned>(self, bytes: &[u8]) -> Result<Backup<T>, String> {
        let backup: Backup<T> =
            serde_json::from_slice(bytes).map_err(|_| "invalid backup format")?;
        if backup.kind != self || backup.version != VERSION {
            return Err("wrong backup kind or version".into());
        }
        Ok(backup)
    }
}

fn absolute(file: &str) -> Result<PathBuf, String> {
    std::env::current_dir()
        .map(|dir| dir.join(file))
        .map_err(|_| "cannot resolve backup path".into())
}

fn create_backup(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = safe_file::open_dir(path.parent().ok_or("missing directory")?)?;
    let name = path.file_name().ok_or("missing file name")?;
    let fd = openat(
        &parent,
        name,
        OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| "cannot create a new backup file")?;
    let mut file = File::from(fd);
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "backup write failed; discard incomplete file".into())
}

pub(crate) fn read<T: DeserializeOwned + Default>(
    dir: &OwnedFd,
    name: &str,
    max: u64,
) -> Result<T, String> {
    match safe_file::read_in_dir(dir, name, max)? {
        ReadFile::Missing => Ok(T::default()),
        ReadFile::Bytes(bytes) => {
            serde_json::from_slice(&bytes).map_err(|_| format!("invalid {name}"))
        }
        ReadFile::Skip(_) => Err(format!("refused {name}")),
    }
}

/// All decoding, merging, encoding and size checks precede the first rename.
#[derive(Default)]
pub(crate) struct Plan {
    pub summary: Value,
    files: Vec<(&'static str, Vec<u8>)>,
}

impl Plan {
    pub fn stage(
        &mut self,
        name: &'static str,
        data: &impl Serialize,
        max: u64,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec(data).map_err(|_| format!("cannot encode {name}"))?;
        if bytes.len() as u64 > max {
            return Err(format!("merged {name} exceeds size limit"));
        }
        self.stage_bytes(name, bytes);
        Ok(())
    }

    pub fn stage_bytes(&mut self, name: &'static str, bytes: Vec<u8>) {
        self.files.push((name, bytes));
    }

    fn commit(&self, dir: &OwnedFd) -> Result<(), String> {
        let mut written = Vec::new();
        for (name, bytes) in &self.files {
            safe_file::write_in_dir(dir, name, bytes)
                .map_err(|_| format!("failed writing {name}; already written: {written:?}"))?;
            written.push(name);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::sessions::{SessionStore, new_session, stop};
    use crate::testutil::temp_dir;

    #[test]
    fn a_backup_cannot_reactivate_a_token_after_purge_or_on_a_fresh_host() {
        let trust =
            console::TrustConfig::parse(include_bytes!("../examples/trust.json")).expect("trust");
        let src = temp_dir("purged");
        let now = unix_now();
        let (session, token) = new_session(
            &trust,
            "test",
            "approver",
            "agents",
            &["example-api".into()],
            30 * 24,
            now,
        )
        .expect("session");
        let id = session.id.clone();
        let mut store = SessionStore::load(&src, &trust).expect("store");
        store.insert(session).expect("insert");
        let bytes = Role::Console
            .export(&safe_file::open_dir(&src).expect("source"))
            .expect("backup");
        let later = now + 8 * 24 * 3600;
        assert!(store.find_token(&token).expect("live").is_open(later));
        store.update(&id, |s| stop(s, now)).expect("stop");
        assert!(store.purge(later).expect("purge"));
        assert!(store.find_token(&token).is_none());

        for path in [src, temp_dir("fresh")] {
            let dir = safe_file::open_dir(&path).expect("destination");
            let backup = Role::Console.decode::<SessionFile>(&bytes).expect("decode");
            backup
                .state
                .restore(&dir, &trust)
                .expect("merge")
                .commit(&dir)
                .expect("commit");
            let restored = SessionStore::load(&path, &trust).expect("reload");
            let row = restored.find_token(&token).expect("history");
            assert!(row.stopped && row.closed_unix.is_some());
            assert!(!row.is_open(later));
        }
    }
}
