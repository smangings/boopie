use std::ffi::OsStr;
use std::fs;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::TcpListener;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};
use std::time::Duration;

use nix::libc;
use nix::sched::{CloneFlags, unshare};
use nix::sys::socket::{
    self, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType,
};
use rustix::fs::{FileType, fstat};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use rustix::thread::{self, CapabilitiesSecureBits, CapabilitySet, CapabilitySets};
use zeroize::Zeroizing;

use super::{Isolation, Launcher, MAX_LAUNCH};

mod filter;

pub(super) fn prepare() -> Result<Isolation, &'static str> {
    for fd in [
        rustix::stdio::stdin(),
        rustix::stdio::stdout(),
        rustix::stdio::stderr(),
    ] {
        let stat = fstat(fd).map_err(|_| "--enforce cannot verify standard streams")?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile | FileType::Fifo => continue,
            FileType::CharacterDevice
                if stat.st_rdev == rustix::fs::makedev(1, 3) || rustix::termios::isatty(fd) =>
            {
                continue;
            }
            _ => {
                return Err(
                    "--enforce requires a terminal, pipe, regular file or /dev/null for standard streams",
                );
            }
        }
    }
    start().map_err(
        |_| "--enforce unavailable: check Linux user/network namespaces, procfs and seccomp",
    )
}

fn start() -> io::Result<Isolation> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (control, peer) = UnixStream::pair()?;
    control.set_read_timeout(Some(Duration::from_secs(5)))?;
    // Re-exec the running image, not a path looked up in PATH or a writable
    // directory. No inherited loader settings, proxy URL, argv or credentials.
    let mut child = {
        let _entered = runtime.enter();
        tokio::process::Command::new("/proc/self/exe")
            .arg("--internal-network-launcher")
            .env_clear()
            .stdin(OwnedFd::from(peer))
            .kill_on_drop(true)
            .spawn()?
    };
    let ready = (|| -> io::Result<_> {
        send_fd(&control, io::stdin())?;
        let listener = TcpListener::from(receive_fd(&control)?);
        listener.set_nonblocking(true)?;
        control.set_nonblocking(true)?;
        let _entered = runtime.enter();
        Ok((
            tokio::net::TcpListener::from_std(listener)?,
            tokio::net::UnixStream::from_std(control)?,
        ))
    })();
    let (listener, control) = match ready {
        Ok(pair) => pair,
        Err(err) => {
            let _ = runtime.block_on(child.kill());
            return Err(err);
        }
    };
    Ok(Isolation {
        runtime,
        listener: Some(listener),
        launcher: Launcher {
            child: Some(child),
            control,
        },
    })
}

fn send_fd(socket: impl AsFd, fd: impl AsFd) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [fd.as_fd()];
    if !control.push(SendAncillaryMessage::ScmRights(&fds))
        || sendmsg(
            socket,
            &[IoSlice::new(b"!")],
            &mut control,
            SendFlags::NOSIGNAL,
        )? != 1
    {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    Ok(())
}

fn receive_fd(socket: impl AsFd) -> io::Result<OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let msg = recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    if msg.bytes == 1
        && byte == *b"!"
        && let Some(RecvAncillaryMessage::ScmRights(mut fds)) = control.drain().next()
        && let Some(fd) = fds.next()
    {
        return Ok(fd);
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// Internal mode of the single-threaded CLI, before any configuration or
/// runtime initialization. The parent reports setup failures, without data.
pub fn network_launcher() -> ExitCode {
    launch().unwrap_or(ExitCode::FAILURE)
}

fn launch() -> io::Result<ExitCode> {
    // Nothing except stdio is owned by this fresh process yet. Include FDs
    // above the current rlimit. The directory FD is gone after collection.
    let inherited = fs::read_dir("/proc/self/fd")?
        .map(|entry| {
            entry?
                .file_name()
                .to_string_lossy()
                .parse::<i32>()
                .map_err(io::Error::other)
        })
        .collect::<io::Result<Vec<_>>>()?;
    for fd in inherited.into_iter().filter(|fd| *fd > 2) {
        match nix::unistd::close(fd) {
            Ok(()) | Err(nix::errno::Errno::EBADF) => (),
            Err(err) => return Err(err.into()),
        }
    }
    let mut control = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    rustix::stdio::dup2_stdin(receive_fd(&control)?)?;
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n"))?;
    fs::write("/proc/self/setgroups", "deny\n")?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n"))?;
    enable_loopback()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    thread::set_no_new_privs(true)?;
    thread::set_capabilities_secure_bits(
        CapabilitiesSecureBits::NO_ROOT | CapabilitiesSecureBits::NO_ROOT_LOCKED,
    )?;
    thread::clear_ambient_capability_set()?;
    thread::set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    )?;
    filter::install()?;
    send_fd(&control, listener)?;

    let mut size = [0; size_of::<usize>()];
    control.read_exact(&mut size)?;
    let len = usize::from_ne_bytes(size);
    if len > MAX_LAUNCH {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    control.read_exact(&mut bytes)?;
    drop(control);
    let mut cmd = decode(&bytes)?;
    drop(bytes);
    let err = cmd.exec();
    let _ = writeln!(
        io::stderr(),
        "boopie: cannot start the command ({})",
        err.kind()
    );
    Ok(ExitCode::from(crate::run::start_failure_code(err.kind())))
}

fn decode(data: &[u8]) -> io::Result<Command> {
    let bad = io::ErrorKind::InvalidData;
    let mut fields = data.strip_suffix(&[0]).ok_or(bad)?.split(|b| *b == 0);
    let mut env = Vec::new();
    loop {
        let field = fields.next().ok_or(bad)?;
        if field.is_empty() {
            break;
        }
        let at = field.iter().position(|b| *b == b'=').ok_or(bad)?;
        env.push((
            OsStr::from_bytes(&field[..at]),
            OsStr::from_bytes(&field[at + 1..]),
        ));
    }
    let mut cmd = Command::new(OsStr::from_bytes(fields.next().ok_or(bad)?));
    cmd.args(fields.map(OsStr::from_bytes))
        .env_clear()
        .envs(env);
    Ok(cmd)
}

#[test]
fn launch_preserves_unix_bytes_and_keeps_values_out_of_argv() {
    let mut command = Command::new("tool");
    let arg = OsStr::from_bytes(b"arg\xff");
    let secret = "synthetic=secret\nvalue";
    command.arg(arg).env("DEMO", secret).env_remove("PATH");
    let data = super::launch_message(&command, false).expect("encode");
    let child = decode(&data).expect("decode");
    assert_eq!(child.get_program(), command.get_program());
    assert!(child.get_args().eq([arg]));
    assert!(
        child
            .get_envs()
            .eq([(OsStr::new("DEMO"), Some(OsStr::new(secret)))])
    );
    assert!(decode(&data[..data.len() - 1]).is_err());
}

// RTM_NEWLINK for the fresh network namespace's sole interface (index 1).
// Use the kernel directly, never invoke an external helper with capabilities.
fn enable_loopback() -> io::Result<()> {
    let socket = socket::socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    let fd = socket.as_raw_fd();
    let mut request = [0u8; 32]; // nlmsghdr followed by ifinfomsg
    request[..4].copy_from_slice(&32u32.to_ne_bytes());
    request[4..6].copy_from_slice(&libc::RTM_NEWLINK.to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    request[20..24].copy_from_slice(&1i32.to_ne_bytes());
    request[24..28].copy_from_slice(&libc::IFF_UP.to_ne_bytes()); // flags
    request[28..32].copy_from_slice(&libc::IFF_UP.to_ne_bytes()); // change mask
    socket::sendto(fd, &request, &NetlinkAddr::new(0, 0), MsgFlags::empty())?;
    let mut reply = [0; 128];
    if socket::recv(fd, &mut reply, MsgFlags::empty())? < 20
        || reply[4..6] != (libc::NLMSG_ERROR as u16).to_ne_bytes()
        || reply[16..20] != [0; 4]
    {
        return Err(io::Error::other("cannot enable private loopback"));
    }
    Ok(())
}
