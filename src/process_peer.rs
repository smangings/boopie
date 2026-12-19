//! Kernel identity and the local run protocol shared by both Unix hops.
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::time::Duration;

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{getsockopt, sockopt::PeerPidfd};
use tokio::net::{UnixListener, UnixStream, unix::SocketAddr};
use tokio::time::{Instant, sleep_until};

pub const SOCKET: &str = "BOOPIE_RUN_SOCKET";
pub const HELLO: &[u8] = b"boopie-run-1\n";
pub const TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_RUN: usize = 8192;

pub type Accepted = io::Result<(UnixStream, SocketAddr)>;

/// A failed accept must not end the listener's owner. Store the deadline
/// outside the select branch: other work can cancel the sleep, but cannot
/// shorten or restart the backoff. Never log the socket path or error text.
pub struct Incoming<F> {
    label: &'static str,
    accept: F,
    retry_at: Option<Instant>,
}

impl<F: AsyncFnMut(&UnixListener) -> Accepted> Incoming<F> {
    pub fn new(label: &'static str, accept: F) -> Self {
        Self {
            label,
            accept,
            retry_at: None,
        }
    }

    pub async fn next(&mut self, listener: &UnixListener) -> UnixStream {
        loop {
            if let Some(until) = self.retry_at {
                sleep_until(until).await;
                self.retry_at = None;
            }
            match (self.accept)(listener).await {
                Ok((stream, _)) => return stream,
                Err(err) => {
                    let _ = writeln!(io::stderr(), "{}", accept_error(self.label, &err));
                    self.retry_at = Some(Instant::now() + Duration::from_millis(50));
                }
            }
        }
    }
}

fn accept_error(label: &'static str, err: &io::Error) -> String {
    format!("boopie {label}: accept ({})", err.kind())
}

#[cfg(test)]
pub fn fail_once() -> impl AsyncFnMut(&UnixListener) -> Accepted {
    let mut failed_at = None;
    async move |listener| {
        let Some(start): Option<Instant> = failed_at else {
            failed_at = Some(Instant::now());
            return Err(io::ErrorKind::ConnectionAborted.into());
        };
        assert!(start.elapsed() >= Duration::from_millis(50));
        listener.accept().await
    }
}

// Only the console account (and root) may replace the socket or a path
// component. A sticky ancestor like /tmp can contain a private directory.
pub fn trusted(path: &Path, owner: u32) -> bool {
    if !path.is_absolute() || path.components().any(|p| p == Component::ParentDir) {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    parent.ancestors().all(|dir| {
        std::fs::symlink_metadata(dir).is_ok_and(|m| {
            m.is_dir()
                && if dir == parent {
                    m.uid() == owner && m.mode() & 0o027 == 0
                } else {
                    (m.uid() == 0 || m.uid() == owner)
                        && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0)
                }
        })
    })
}

pub struct Peer {
    pub uid: u32,
    pid: i32,
    lifetime: OwnedFd,
}

impl Peer {
    pub fn pin(stream: &UnixStream) -> io::Result<Self> {
        let cred = stream.peer_cred()?;
        let pid = cred
            .pid()
            .filter(|p| *p > 0)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        // pidfd_open(cred.pid()) would race exit and numeric PID reuse.
        let fd = getsockopt(stream, PeerPidfd)?;
        let peer = Self {
            uid: cred.uid(),
            pid,
            lifetime: fd,
        };
        if !peer.live() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(peer)
    }

    pub fn live(&self) -> bool {
        let mut fds = [PollFd::new(self.lifetime.as_fd(), PollFlags::POLLIN)];
        poll(&mut fds, PollTimeout::ZERO) == Ok(0)
    }

    pub fn matches(&self, stream: &UnixStream) -> bool {
        // Both peers must be live across the comparison, not just have
        // equal numbers from different incarnations of the process.
        Self::pin(stream).is_ok_and(|peer| peer.pid == self.pid && peer.uid == self.uid)
            && self.live()
    }

    pub fn is_child(stream: &UnixStream, pid: i32, uid: u32) -> bool {
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        let Ok(peer) = Self::pin(stream) else {
            return false;
        };
        // Require this exact socket peer to be a live, waitable child too,
        // even if SIGCHLD was ignored and the PID was auto-reaped.
        let flags = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        peer.pid == pid
            && peer.uid == uid
            && matches!(
                waitid(WaitId::PidFd(peer.lifetime.as_fd()), flags),
                Ok(None)
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};

    #[tokio::test(start_paused = true)]
    async fn repeated_failures_keep_the_deadline_across_select_cancellation() {
        use std::cell::Cell;
        use tokio::time::advance;

        let path = crate::testutil::temp_dir("retry").join("private-socket");
        let listener = UnixListener::bind(&path).expect("bind");
        let attempts = Cell::new(0);
        let mut incoming = Incoming::new("child proxy", async |_| {
            attempts.set(attempts.get() + 1);
            let err = io::Error::other("/private-socket key-canary");
            assert_eq!(
                accept_error("child proxy", &err),
                format!("boopie child proxy: accept ({})", err.kind())
            );
            Err(err)
        });
        // Simulate unrelated ready branches continually dropping the accept
        // future. Retry neither early nor 50 ms after the last cancellation.
        for tick in 0..=20 {
            tokio::select! {
                biased;
                _ = incoming.next(&listener) => panic!("unexpected stream"),
                _ = std::future::ready(()) => (),
            }
            assert_eq!(attempts.get(), 1 + tick / 5);
            advance(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn connected_socket_does_not_outlive_its_pinned_peer() {
        let path = crate::testutil::temp_dir("peer").join("socket");
        let listener = tokio::net::UnixListener::bind(&path).expect("listener");
        let mut child = tokio::process::Command::new("python3")
            .args(["-c", "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(1)"])
            .arg(&path).kill_on_drop(true).spawn().expect("child");
        let (stream, _) = tokio::time::timeout(TIMEOUT, listener.accept())
            .await
            .expect("connect")
            .expect("peer");
        let peer = Peer::pin(&stream).expect("live peer");
        assert!(peer.matches(&stream));
        assert!(!Peer::is_child(&stream, peer.pid, peer.uid.wrapping_add(1)));
        child.kill().await.expect("reap");
        assert!(!peer.live() && !peer.matches(&stream));
    }

    #[tokio::test]
    async fn absent_or_non_child_kernel_identity_is_not_authority() {
        let fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_NONBLOCK,
            None,
        )
        .expect("socket");
        let unconnected = UnixStream::from_std(fd.into()).expect("stream");
        assert!(Peer::pin(&unconnected).is_err());
        let (a, _b) = UnixStream::pair().expect("pair");
        let peer = Peer::pin(&a).expect("kernel peer");
        assert!(!Peer::is_child(&a, peer.pid, peer.uid));
    }
}
