//! One console writes the switch. Brokers hold the shared directory lock
//! through each reply. Never lock a file replaced by rename. Neither the
//! state file alone nor absence of a pause file authorizes a release.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use rustix::fs::{FlockOperation, flock, fsync, renameat};
use serde::{Deserialize, Serialize};

use crate::safe_file::{self, ReadFile};

const SWITCH: &str = "kill-switch.json";
const COMMIT: &str = "kill-switch.commit";
const STAGED: &str = "kill-switch.staged";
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
    /// Derived only from the independent commit record, never from input.
    #[serde(skip)]
    pub incomplete: bool,
}

impl State {
    fn next(&self) -> Result<Self, String> {
        Ok(Self {
            revision: self.revision.checked_add(1).ok_or(UNAVAILABLE)?,
            paused: !self.paused,
            incomplete: false,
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

    /// A missing, torn or unrelated receipt means a pause in progress. Round
    /// an uncommitted running revision UP, never reuse or roll back a revision.
    fn effective(mut self, dir: &OwnedFd) -> Result<Self, String> {
        if Self::read(dir, COMMIT).ok().flatten().as_ref() != Some(&self) {
            if !self.paused {
                self = self.next()?;
            }
            self.incomplete = true;
        }
        Ok(self)
    }

    fn replace(&self, dir: &OwnedFd, name: &str) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(|_| UNAVAILABLE)?;
        safe_file::write_in_dir(dir, name, &bytes)
    }

    fn save(&self, dir: &OwnedFd, name: &str) -> Result<(), String> {
        self.replace(dir, name)?;
        fsync(dir).map_err(|_| UNAVAILABLE.to_owned())
    }
}

pub(crate) struct Control {
    path: PathBuf,
    local: OwnedFd,
    id: String,
    shared: bool,
    writer: Option<File>,
    // A failed receipt withdrawal cannot alert a peer via broken storage.
    // Refuse releases locally even if the old running receipt is readable.
    canary_failed: Arc<AtomicBool>,
    #[cfg(test)]
    pub fail_resume_at: std::sync::Mutex<Option<&'static str>>,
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
            Some(state) => state.effective(&dir)?,
            None if writer && !initialized && binding.is_none() => {
                let state = State {
                    version: 1,
                    id: crate::util::random_hex(16),
                    shared: shared.is_some(),
                    revision: 0,
                    paused: false,
                    incomplete: false,
                };
                state.save(&dir, SWITCH)?;
                state.save(&dir, COMMIT)?;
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
        let cleanup = state.paused
            || binding.as_ref().map_or(0, |b| b.revision).saturating_add(1) < state.revision;
        Ok((
            Self {
                path: path.to_owned(),
                local,
                id: state.id.clone(),
                shared: state.shared,
                writer: owner,
                canary_failed: Arc::default(),
                #[cfg(test)]
                fail_resume_at: Default::default(),
            },
            state,
            cleanup,
        ))
    }

    pub fn applied(&self, state: &State) -> Result<(), String> {
        state
            .save(&self.local, BINDING)
            .map_err(|_| UNAVAILABLE.to_owned())?;
        if self.writer.is_none() && !state.paused {
            self.canary_failed.store(false, Ordering::Release);
        }
        Ok(())
    }

    pub fn read(&self) -> Result<(OwnedFd, State), String> {
        let dir = locked(&self.path, FlockOperation::LockShared)?;
        let state = self.checked(&dir)?.effective(&dir)?;
        let binding = State::read(&self.local, BINDING)?.ok_or(UNAVAILABLE)?;
        if binding.id != self.id
            || binding.shared != self.shared
            || binding.revision > state.revision
        {
            return Err(UNAVAILABLE.into());
        }
        // Only a completed operator pause clears the console latch. A
        // broker may rejoin only after observing a newer running revision.
        if self.canary_failed.load(Ordering::Acquire)
            && (self.writer.is_some() || state.paused || state.revision <= binding.revision)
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

    /// A canary may withdraw the running receipt, never issue one. Both
    /// processes refuse releases immediately, even if the console is offline.
    /// Only the console can complete the drain, audit the pause or resume.
    pub(crate) fn canary_pause(
        &self,
        activate: Option<crate::canary::Activate>,
    ) -> crate::canary::Activate {
        let failed = Arc::clone(&self.canary_failed);
        let activate = activate.unwrap_or_else(|| self.withdraw_receipt());
        Arc::new(move || activate().inspect_err(|_| failed.store(true, Ordering::Release)))
    }

    fn withdraw_receipt(&self) -> crate::canary::Activate {
        let path = self.path.clone();
        let id = self.id.clone();
        let shared = self.shared;
        std::sync::Arc::new(move || {
            let dir = locked(&path, FlockOperation::LockExclusive)?;
            let state = State::read(&dir, SWITCH)?
                .filter(|s| s.id == id && s.shared == shared)
                .ok_or(UNAVAILABLE)?;
            if !state.paused {
                safe_file::unlink_in_dir(&dir, COMMIT)?;
                fsync(&dir).map_err(|_| UNAVAILABLE)?;
            }
            Ok(())
        })
    }

    fn exclusive(&self) -> Result<OwnedFd, String> {
        if self.writer.is_none() {
            return Err(UNAVAILABLE.into());
        }
        locked(&self.path, FlockOperation::LockExclusive)
    }

    /// Removing the old authorization IS the pause intent. Persist it before
    /// touching the main file. A crash or write failure then requires `on`.
    pub fn begin_pause(&self, state: &mut State) -> Result<(), String> {
        let dir = self.exclusive()?;
        let raw = self.checked(&dir)?;
        let mut paused = if raw.paused { raw } else { raw.next()? };
        if paused.revision < state.revision {
            return Err(UNAVAILABLE.into());
        }
        safe_file::unlink_in_dir(&dir, COMMIT)?;
        paused.incomplete = true;
        *state = paused;
        fsync(&dir).map_err(|_| UNAVAILABLE)?;
        state.save(&dir, SWITCH)?;
        self.applied(state)
    }

    /// The receipt for an odd revision attests to cleanup, drain and audit.
    pub fn complete_pause(&self, state: &mut State) -> Result<(), String> {
        let dir = self.exclusive()?;
        let raw = self.checked(&dir)?;
        if !raw.paused || raw.revision != state.revision {
            return Err(UNAVAILABLE.into());
        }
        raw.save(&dir, COMMIT)?;
        self.canary_failed.store(false, Ordering::Release);
        *state = raw;
        Ok(())
    }

    #[cfg(test)]
    fn fault(&self, point: &str) -> Result<(), String> {
        let mut fail = self.fail_resume_at.lock().expect("fault lock");
        if *fail == Some(point) {
            *fail = None;
            return Err(UNAVAILABLE.into());
        }
        Ok(())
    }

    /// The old (paused) receipt cannot authorize the running revision. Sync
    /// both the new state and the staged receipt while admission is CLOSED.
    /// The last atomic rename is the commit point, not a fallible rollback.
    /// If a crash loses this last rename, readers see the old receipt and
    /// require another explicit pause/recovery. Never promote a staged file
    /// during recovery. No operation after commit can report a failed resume.
    pub fn resume(&self, state: &mut State) -> Result<(), String> {
        let dir = self.exclusive()?;
        if !state.paused || state.incomplete || self.checked(&dir)?.effective(&dir)? != *state {
            return Err(UNAVAILABLE.into());
        }
        let next = state.next()?;
        let mut recovery = next.next()?;
        recovery.incomplete = true;
        next.replace(&dir, SWITCH)?;
        *state = recovery;
        #[cfg(test)]
        self.fault("state sync")?;
        fsync(&dir).map_err(|_| UNAVAILABLE)?;
        #[cfg(test)]
        self.fault("stage")?;
        next.replace(&dir, STAGED)?;
        #[cfg(test)]
        self.fault("final sync")?;
        fsync(&dir).map_err(|_| UNAVAILABLE)?;
        #[cfg(test)]
        self.fault("commit")?;
        renameat(&dir, STAGED, &dir, COMMIT).map_err(|_| UNAVAILABLE)?;
        *state = next;
        Ok(())
    }
}
