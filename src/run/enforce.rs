//! Prepare the actual command process before asking for approval. Only a
//! private socket connects it to the parent. Readiness is a listening FD,
//! sent *after* lockdown; the launch message is sent only after issuance.
use std::collections::BTreeMap;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::process::Command;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Child;
use zeroize::Zeroizing;

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "enforce/linux.rs"]
mod platform;

#[cfg(not(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod platform {
    use super::*;
    use std::process::ExitCode;
    pub(super) fn prepare() -> Result<Isolation, &'static str> {
        Err("--enforce requires Linux on x86-64 or arm64")
    }
    pub fn network_launcher() -> ExitCode {
        ExitCode::FAILURE
    }
}

pub use platform::network_launcher;
pub(super) fn prepare() -> Result<Isolation, &'static str> {
    platform::prepare()
}

pub(super) struct Isolation {
    pub runtime: tokio::runtime::Runtime,
    pub listener: Option<tokio::net::TcpListener>,
    pub launcher: Launcher,
}

impl Drop for Isolation {
    fn drop(&mut self) {
        // The synchronous run entry point owns this guard outside block_on.
        // On denial, interrupted issuance or setup failure there is no exec.
        if let Some(mut child) = self.launcher.child.take() {
            let _ = self.runtime.block_on(child.kill());
        }
    }
}

pub(super) struct Launcher {
    child: Option<Child>,
    control: tokio::net::UnixStream,
}

// Linux caps a single exec's strings at 6 MiB. Length-prefix the entire
// message: EOF, including a parent dying mid-transfer, never authorizes exec.
const MAX_LAUNCH: usize = 8 * 1024 * 1024;

impl Launcher {
    pub async fn launch(&mut self, cmd: &Command, inherit: bool) -> io::Result<Child> {
        let mut child = self
            .child
            .take()
            .ok_or_else(|| io::Error::other("missing launcher"))?;
        let send = async {
            let data = launch_message(cmd, inherit)?;
            self.control.write_all(&data.len().to_ne_bytes()).await?;
            self.control.write_all(&data).await
        };
        match tokio::time::timeout(Duration::from_secs(5), send)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        {
            Ok(()) => Ok(child),
            Err(err) => {
                let _ = child.kill().await;
                Err(err)
            }
        }
    }
}

// Command::get_envs exposes only explicit changes. Apply removals as well
// as assignments, preserving arbitrary Unix bytes and empty argv entries.
fn launch_message(cmd: &Command, inherit: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let changes: BTreeMap<_, _> = cmd.get_envs().collect();
    let mut data = Zeroizing::new(Vec::new());
    let mut append = |name: &std::ffi::OsStr, value: &std::ffi::OsStr| -> io::Result<()> {
        if name.is_empty() || name.as_bytes().contains(&b'=') || value.as_bytes().contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        data.extend_from_slice(name.as_bytes());
        data.push(b'=');
        data.extend_from_slice(value.as_bytes());
        data.push(0);
        Ok(())
    };
    if inherit {
        for (name, value) in std::env::vars_os() {
            if !changes.contains_key(name.as_os_str()) {
                append(&name, &value)?;
            }
        }
    }
    for (name, value) in changes {
        if let Some(value) = value {
            append(name, value)?;
        }
    }
    data.push(0);
    for arg in std::iter::once(cmd.get_program()).chain(cmd.get_args()) {
        if arg.as_bytes().contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        data.extend_from_slice(arg.as_bytes());
        data.push(0);
    }
    if data.len() > MAX_LAUNCH {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(data)
}
