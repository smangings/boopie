//! A private network namespace supplies the address boundary. Seccomp also
//! excludes host IPC sockets, other protocol families, new listeners and
//! ways to acquire sockets without the filtered socket(2) entry point.
use std::io;

use nix::libc;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen::Dword, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch,
};

pub(super) fn install() -> io::Result<()> {
    let filter = compile().map_err(io::Error::other)?;
    seccompiler::apply_filter(&filter).map_err(io::Error::other)
}

fn compile() -> Result<BpfProgram, seccompiler::BackendError> {
    let arch = TargetArch::try_from(std::env::consts::ARCH)?;
    // A rule matches if *all* its conditions hold. Refuse a socket if
    // *any* argument is outside its allowlist, ignoring upper register bits
    // just as the kernel does for int arguments.
    let outside = |arg, allowed: &[i32]| {
        SeccompRule::new(
            allowed
                .iter()
                .map(|&v| SeccompCondition::new(arg, Dword, SeccompCmpOp::Ne, v as u64))
                .collect::<Result<_, _>>()?,
        )
    };
    let stream = libc::SOCK_STREAM;
    let stream_only = || {
        outside(
            1,
            &[
                stream,
                stream | libc::SOCK_CLOEXEC,
                stream | libc::SOCK_NONBLOCK,
                stream | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            ],
        )
    };
    let tcp_only = vec![
        outside(0, &[libc::AF_INET])?,
        stream_only()?,
        outside(2, &[0, libc::IPPROTO_TCP])?,
    ];
    // Keep anonymous stream pairs for local wakeups. Datagram pairs can
    // address filesystem sockets, so don't allow them even when paired.
    let local_pair = vec![
        outside(0, &[libc::AF_UNIX])?,
        stream_only()?,
        outside(2, &[0])?,
    ];
    let new_user = libc::CLONE_NEWUSER as u64;
    let filter = SeccompFilter::new(
        [
            (libc::SYS_socket, tcp_only),
            (libc::SYS_socketpair, local_pair),
            (libc::SYS_bind, vec![]),
            (libc::SYS_listen, vec![]),
            (libc::SYS_setns, vec![]),
            (libc::SYS_unshare, vec![]),
            (
                libc::SYS_clone,
                vec![SeccompRule::new(vec![SeccompCondition::new(
                    0,
                    Dword,
                    SeccompCmpOp::MaskedEq(new_user),
                    new_user,
                )?])?],
            ),
            (libc::SYS_clone3, vec![]),
            (libc::SYS_io_uring_setup, vec![]),
            (libc::SYS_io_uring_enter, vec![]),
            (libc::SYS_io_uring_register, vec![]),
            (libc::SYS_pidfd_getfd, vec![]),
            (libc::SYS_ptrace, vec![]),
            (libc::SYS_process_vm_readv, vec![]),
            (libc::SYS_process_vm_writev, vec![]),
        ]
        .into(),
        SeccompAction::Allow,
        // In particular, let libc fall back from clone3 (opaque argument
        // block) to clone (inspectable flags) for ordinary threads and forks.
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )?;
    let program: BpfProgram = filter.try_into()?;
    #[cfg(target_arch = "x86_64")]
    let program = reject_x32(program);
    Ok(program)
}

// seccompiler checks the audit architecture, but x32 shares x86-64's tag.
// Reject tagged numbers and the legacy x32 range before native dispatch.
#[cfg(target_arch = "x86_64")]
fn reject_x32(program: BpfProgram) -> BpfProgram {
    use seccompiler::sock_filter;
    let insn = |code: u32, k, jf| sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };
    let mut checked = vec![
        insn(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0), // seccomp_data.nr
        insn(libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K, 512, 1),
        insn(
            libc::BPF_RET | libc::BPF_K,
            libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
            0,
        ),
    ];
    checked.extend(program);
    checked
}

#[test]
fn only_tcp_and_private_stream_pairs_survive_the_filter() {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket, socketpair};
    // No namespaces or privileged runner needed. Apply to a disposable
    // thread, never to the test harness or the parent proxy.
    std::thread::spawn(|| {
        install().expect("install filter");
        let flags = SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK;
        assert!(socket(AddressFamily::Inet, SockType::Stream, flags, None).is_ok());
        for (family, kind) in [
            (AddressFamily::Inet, SockType::Datagram),
            (AddressFamily::Inet6, SockType::Stream),
            (AddressFamily::Unix, SockType::Stream),
            (AddressFamily::Netlink, SockType::Raw),
        ] {
            assert!(socket(family, kind, flags, None).is_err());
        }
        assert!(socketpair(AddressFamily::Unix, SockType::Datagram, None, flags).is_err());
        assert!(std::os::unix::net::UnixStream::pair().is_ok());
        assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
    })
    .join()
    .expect("filtered thread");
}
