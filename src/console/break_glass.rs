//! A second check on local operator approvals, never an approver identity.
//! One console owns the state directory. Serialize checks across all peers
//! and requests and durably spend the step before attempting a decision.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroizing;

use crate::safe_file::{self, ReadFile};
use crate::util::unix_now;

pub(super) const SEED: &str = "break_glass_seed";
const STATE: &str = "break-glass.json";
const MAX_ATTEMPTS: usize = 5;
const INVALID_STATE: &str = "break-glass.json: missing, unsafe or invalid verification state";
const INVALID_SEED: &str = "break_glass_seed: expected a private 32-byte seed in unpadded Base32";

pub(super) struct Verifier {
    totp: Totp,
    pub(super) clock: fn() -> u64,
    dir: OwnedFd,
    state: Mutex<State>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct State {
    used_step: u64,
    attempts: Vec<u64>,
}

impl State {
    // Provision explicitly. A missing file must never reset replay protection.
    fn load(dir: &OwnedFd) -> Result<Self, &'static str> {
        let Ok(ReadFile::Bytes(bytes)) = safe_file::read_in_dir(dir, STATE, 512) else {
            return Err(INVALID_STATE);
        };
        let state: Self = serde_json::from_slice(&bytes).map_err(|_| INVALID_STATE)?;
        if state.attempts.len() > MAX_ATTEMPTS || !state.attempts.is_sorted() {
            return Err(INVALID_STATE);
        }
        Ok(state)
    }

    fn save(&self, dir: &OwnedFd) -> Result<(), ()> {
        let bytes = serde_json::to_vec(self).map_err(|_| ())?;
        safe_file::write_in_dir(dir, STATE, &bytes).map_err(|_| ())?;
        rustix::fs::fsync(dir).map_err(|_| ())
    }
}

fn read_seed(creds: &Path) -> Result<Totp, &'static str> {
    let bytes = match crate::sealed::read_if_sealed(creds, SEED).map_err(|_| INVALID_SEED)? {
        Some(bytes) => bytes,
        None => match safe_file::read_path(&creds.join(SEED), 54) {
            Ok(ReadFile::Bytes(bytes)) => Zeroizing::new(bytes),
            _ => return Err(INVALID_SEED),
        },
    };
    let text = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(&bytes);
    if text.len() != 52 {
        return Err(INVALID_SEED);
    }
    let secret = data_encoding::BASE32_NOPAD
        .decode(text)
        .map_err(|_| INVALID_SEED)?;
    Builder::new()
        .with_algorithm(Algorithm::SHA256)
        .with_secret(secret)
        .with_digits(8)
        .with_step_duration(30)
        .with_skew(0)
        .build()
        .map_err(|_| INVALID_SEED)
}

pub(super) enum Check {
    Verified,
    Rejected,
    Limited,
    Unavailable,
}

impl Verifier {
    pub(super) fn open(creds: &Path, dir: &OwnedFd) -> Result<Self, String> {
        Ok(Self {
            totp: read_seed(creds)?,
            clock: unix_now,
            dir: dir.try_clone().map_err(|_| INVALID_STATE)?,
            state: Mutex::new(State::load(dir)?),
        })
    }

    pub(super) fn verify(&self, code: &str) -> Check {
        let Ok(mut state) = self.state.lock() else {
            return Check::Unavailable;
        };
        // Refuse lost or replaced state, including after a failed write.
        if State::load(&self.dir).as_ref() != Ok(&*state) {
            return Check::Unavailable;
        }
        let now = (self.clock)();
        if now == 0 || state.attempts.last().is_some_and(|&last| now < last) {
            return Check::Unavailable;
        }
        state.attempts.retain(|&at| now - at < 60);
        if state.attempts.len() >= MAX_ATTEMPTS {
            return Check::Limited;
        }
        state.attempts.push(now);
        // Totp::check compares tokens in constant time and returns the matched
        // counter. A wall clock rollback cannot reopen an earlier step.
        let result = if code.len() == 8
            && code.bytes().all(|b| b.is_ascii_digit())
            && let Some(step) = self.totp.check(code, now)
            && step > state.used_step
        {
            state.used_step = step;
            Check::Verified
        } else {
            Check::Rejected
        };
        if state.save(&self.dir).is_err() {
            return Check::Unavailable;
        }
        result
    }
}
