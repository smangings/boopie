//! One console writes the switch. Brokers hold a shared directory lock from
//! the authoritative read through the synchronous handoff of each reply.
//! Never lock the JSON file itself: replacement changes its inode.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, flock, fsync};
use serde::{Deserialize, Serialize};

use crate::safe_file::{self, ReadFile};

const SWITCH: &str = "kill-switch.json";
const BINDING: &str = "kill-switch.binding";
const WRITER: &str = "kill-switch.writer";
pub(crate) const UNAVAILABLE: &str =
    "kill switch unavailable; check the control directory and binding";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    version: u8,
    id: String,
    pub shared: bool,
    pub revision: u64,
    pub paused: bool,
}

impl State {
    pub fn next(&self) -> Result<Self, String> {
        Ok(Self {
            revision: self.revision.checked_add(1).ok_or(UNAVAILABLE)?,
            paused: !self.paused,
            ..self.clone()
        })
    }

    fn read(dir: &OwnedFd, name: &str) -> Result<Option<Self>, String> {
        let bytes = match safe_file::read_in_dir(dir, name, 512)? {
            ReadFile::Missing => return Ok(None),
            ReadFile::Skip(_) => return Err(UNAVAILABLE.into()),
            ReadFile::Bytes(bytes) => bytes,
        };
        let state: Self = serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)?;
        if state.version != 1
            || state.id.len() != 32
            || !state.id.bytes().all(|b| b.is_ascii_hexdigit())
            || state.paused != (state.revision % 2 == 1)
        {
            return Err(UNAVAILABLE.into());
        }
        Ok(Some(state))
    }

    fn save(&self, dir: &OwnedFd, name: &str) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(|_| UNAVAILABLE)?;
        safe_file::write_in_dir(dir, name, &bytes)?;
        fsync(dir).map_err(|_| UNAVAILABLE.to_owned())
    }
}

pub(crate) struct Control {
    path: PathBuf,
    local: OwnedFd,
    id: String,
    shared: bool,
    writer: Option<File>,
}

fn directory(path: &Path) -> Result<OwnedFd, String> {
    let fd = safe_file::open_dir(path)?;
    safe_file::require_private_dir(&fd)?;
    Ok(fd)
}

fn locked(path: &Path, op: FlockOperation) -> Result<OwnedFd, String> {
    let dir = directory(path)?;
    flock(&dir, op).map_err(|_| UNAVAILABLE)?;
    Ok(dir)
}

impl Control {
    /// Only a first-time console can initialize a switch. Pin its identity
    /// locally so losing the shared mount or its setting cannot reset it.
    pub fn console(local: &Path, shared: Option<&Path>) -> Result<(Self, State, bool), String> {
        Self::open(local, shared, true).map_err(|_| UNAVAILABLE.to_owned())
    }

    pub fn broker(local: &Path, shared: Option<&Path>) -> Result<Option<Self>, String> {
        if shared.is_none() {
            if State::read(&directory(local)?, BINDING)?.is_some() {
                return Err(UNAVAILABLE.into());
            }
            return Ok(None);
        }
        let (control, state, _) = Self::open(local, shared, false).map_err(|_| UNAVAILABLE)?;
        control.applied(&state)?;
        Ok(Some(control))
    }

    fn open(
        local: &Path,
        shared: Option<&Path>,
        writer: bool,
    ) -> Result<(Self, State, bool), String> {
        let path = shared.unwrap_or(local);
        let dir = locked(path, FlockOperation::LockExclusive)?;
        let local = directory(local)?;
        if shared.is_some() {
            let a = rustix::fs::fstat(&local).map_err(|_| UNAVAILABLE)?;
            let b = rustix::fs::fstat(&dir).map_err(|_| UNAVAILABLE)?;
            if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) {
                return Err(UNAVAILABLE.into());
            }
        }
        let binding = State::read(&local, BINDING)?;
        let initialized = !matches!(safe_file::read_in_dir(&dir, WRITER, 0)?, ReadFile::Missing);
        let owner = writer
            .then(|| safe_file::lock_state(path, WRITER))
            .transpose()?;
        let state = match State::read(&dir, SWITCH)? {
            Some(state) => state,
            None if writer && !initialized && binding.is_none() => {
                let state = State {
                    version: 1,
                    id: crate::util::random_hex(16),
                    shared: shared.is_some(),
                    revision: 0,
                    paused: false,
                };
                state.save(&dir, SWITCH)?;
                state
            }
            None => return Err(UNAVAILABLE.into()),
        };
        if state.shared != shared.is_some()
            || binding.as_ref().is_some_and(|old| {
                old.id != state.id || old.shared != state.shared || old.revision > state.revision
            })
        {
            return Err(UNAVAILABLE.into());
        }
        // A resume immediately following our own durable pause needs no
        // cleanup: new sessions can have been created since that resume.
        let cleanup = state.paused
            || binding.as_ref().map_or(0, |b| b.revision).saturating_add(1) < state.revision;
        Ok((
            Self {
                path: path.to_owned(),
                local,
                id: state.id.clone(),
                shared: state.shared,
                writer: owner,
            },
            state,
            cleanup,
        ))
    }

    pub fn applied(&self, state: &State) -> Result<(), String> {
        state
            .save(&self.local, BINDING)
            .map_err(|_| UNAVAILABLE.to_owned())
    }

    pub fn read(&self) -> Result<(OwnedFd, State), String> {
        let dir = locked(&self.path, FlockOperation::LockShared)?;
        let state = self.checked(&dir)?;
        let binding = State::read(&self.local, BINDING)?.ok_or(UNAVAILABLE)?;
        if binding.id != self.id
            || binding.shared != self.shared
            || binding.revision > state.revision
        {
            return Err(UNAVAILABLE.into());
        }
        Ok((dir, state))
    }

    fn checked(&self, dir: &OwnedFd) -> Result<State, String> {
        State::read(dir, SWITCH)?
            .filter(|s| s.id == self.id && s.shared == self.shared)
            .ok_or_else(|| UNAVAILABLE.to_owned())
    }

    pub fn publish(&self, expected: &State, next: &State) -> Result<(), String> {
        let dir = locked(&self.path, FlockOperation::LockExclusive)?;
        if self.writer.is_none() || self.checked(&dir)? != *expected {
            return Err(UNAVAILABLE.into());
        }
        if let Err(err) = next.save(&dir, SWITCH) {
            // A directory sync can fail after rename. While readers are
            // still excluded, try to put the paused state back on resume.
            if expected.paused {
                let _ = expected.save(&dir, SWITCH);
            }
            return Err(err);
        }
        Ok(())
    }
}
