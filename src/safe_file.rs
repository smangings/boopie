//! Open state files without following symlinks.
//!
//! Every open of a grant, identity, or nonce file uses `O_NOFOLLOW`, then
//! `fstat` (regular file, one link, owned by this user, no group or other
//! access) and a bounded read. A symlink is not a file we will read.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, RawMode, fstat, mkdirat, openat, renameat, unlinkat,
};

// `st_mode` is 32 bits on Linux and 16 on macOS; `RawMode` is whichever this platform uses.
const PRIVATE: RawMode = 0o077;

#[derive(Debug)]
pub enum ReadFile {
    Missing,
    /// Not a private regular file. The caller skips it.
    Skip(&'static str),
    Bytes(Vec<u8>),
}

fn flags(extra: OFlags) -> OFlags {
    OFlags::CLOEXEC | OFlags::NOFOLLOW | extra
}

fn io_msg(err: rustix::io::Errno) -> String {
    format!("({})", std::io::Error::from(err).kind())
}

/// Open `path` as a directory. Each component is opened with `O_NOFOLLOW`.
/// `..` is refused. The directory's own mode is checked by the caller when
/// the directory is state: a parent such as `/etc` may be mode 0755.
pub fn open_dir(path: &Path) -> Result<OwnedFd, String> {
    if !path.is_absolute() {
        return Err("path must be absolute".into());
    }
    let mut fd = openat(
        CWD,
        "/",
        flags(OFlags::RDONLY | OFlags::DIRECTORY),
        Mode::empty(),
    )
    .map_err(|e| format!("cannot open / {}", io_msg(e)))?;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                fd = openat(
                    &fd,
                    name,
                    flags(OFlags::RDONLY | OFlags::DIRECTORY),
                    Mode::empty(),
                )
                .map_err(|e| format!("cannot open a directory {}", io_msg(e)))?;
            }
            _ => return Err("path must not contain . or ..".into()),
        }
    }
    Ok(fd)
}

/// The directory is owned by this user and group and other have no access.
pub fn require_private_dir(fd: &OwnedFd) -> Result<(), String> {
    check_dir(fd)
}

fn check_dir(fd: &OwnedFd) -> Result<(), String> {
    let stat = fstat(fd).map_err(|e| format!("cannot stat directory {}", io_msg(e)))?;
    if !FileType::from_raw_mode(stat.st_mode).is_dir() {
        return Err("not a directory".into());
    }
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err("directory is not owned by this user".into());
    }
    if stat.st_mode & PRIVATE != 0 {
        return Err("directory is accessible to group or other".into());
    }
    Ok(())
}

/// Neither a lock nor the audit log may be redirected to another file.
pub(crate) fn open_writer(path: &Path, access: OFlags) -> std::io::Result<File> {
    let fd = openat(
        CWD,
        path,
        flags(access | OFlags::CREATE | OFlags::NONBLOCK),
        Mode::RUSR | Mode::WUSR,
    )?;
    let stat = fstat(&fd)?;
    if !FileType::from_raw_mode(stat.st_mode).is_file()
        || stat.st_nlink != 1
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & PRIVATE != 0
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(fd.into())
}

/// Hold this file for the lifetime of a state writer, including an offline import.
pub(crate) fn lock_state(dir: &Path, name: &str) -> Result<File, String> {
    let file = open_writer(&dir.join(name), OFlags::RDWR)
        .map_err(|e| format!("STATE_DIRECTORY: cannot open {name} ({})", e.kind()))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| format!("STATE_DIRECTORY is in use or cannot be locked ({name})"))?;
    Ok(file)
}

/// Create `name` mode 0700, or open it, under an already-open private directory.
pub fn ensure_private_dir(parent: &OwnedFd, name: &str) -> Result<OwnedFd, String> {
    if name.contains('/') || name.is_empty() || name == "." || name == ".." {
        return Err("directory name is not a single component".into());
    }
    match openat(
        parent,
        name,
        flags(OFlags::RDONLY | OFlags::DIRECTORY),
        Mode::empty(),
    ) {
        Ok(fd) => {
            check_dir(&fd)?;
            Ok(fd)
        }
        Err(err) if std::io::Error::from(err).kind() == std::io::ErrorKind::NotFound => {
            mkdirat(parent, name, Mode::RWXU)
                .map_err(|e| format!("cannot create directory {}", io_msg(e)))?;
            let fd = openat(
                parent,
                name,
                flags(OFlags::RDONLY | OFlags::DIRECTORY),
                Mode::empty(),
            )
            .map_err(|e| format!("cannot open directory {}", io_msg(e)))?;
            check_dir(&fd)?;
            Ok(fd)
        }
        Err(err) => Err(format!("cannot open directory {}", io_msg(err))),
    }
}

/// Read one file in `dir`. `Missing` if it is not there. `Skip` if it is a
/// symlink, the wrong owner, group-readable, hard-linked, or too large.
pub fn read_in_dir(dir: &OwnedFd, name: &str, max: u64) -> Result<ReadFile, String> {
    if !single_component(name) {
        return Ok(ReadFile::Skip("name"));
    }
    let fd = match openat(
        dir,
        name,
        flags(OFlags::RDONLY | OFlags::NONBLOCK),
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(err) if std::io::Error::from(err).kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReadFile::Missing);
        }
        Err(_) => return Ok(ReadFile::Skip("open")),
    };
    let stat = match fstat(&fd) {
        Ok(stat) => stat,
        Err(_) => return Ok(ReadFile::Skip("stat")),
    };
    if !FileType::from_raw_mode(stat.st_mode).is_file() {
        return Ok(ReadFile::Skip("not a regular file"));
    }
    if stat.st_nlink != 1 {
        return Ok(ReadFile::Skip("hard link"));
    }
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Ok(ReadFile::Skip("owner"));
    }
    if stat.st_mode & PRIVATE != 0 {
        return Ok(ReadFile::Skip("mode"));
    }
    if stat.st_size < 0 || stat.st_size as u64 > max {
        return Ok(ReadFile::Skip("size"));
    }
    let mut file = File::from(fd);
    let mut buf = vec![0u8; stat.st_size as usize];
    file.read_exact(&mut buf)
        .map_err(|e| format!("cannot read ({})", e.kind()))?;
    Ok(ReadFile::Bytes(buf))
}

pub fn read_path(path: &Path, max: u64) -> Result<ReadFile, String> {
    let Some(parent) = path.parent() else {
        return Err("path has no directory".into());
    };
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("file name is not UTF-8".into());
    };
    let dir = open_dir(parent)?;
    read_in_dir(&dir, name, max)
}

/// Write `bytes` as `name` in `dir`, mode 0600, replacing any file or symlink
/// of that name. The write goes to a new file in the same directory, then
/// `rename` swaps it into place, which does not follow a symlink.
pub fn write_in_dir(dir: &OwnedFd, name: &str, bytes: &[u8]) -> Result<(), String> {
    if !single_component(name) {
        return Err("file name is not a single component".into());
    }
    let tmp = format!(".{name}.tmp");
    if tmp.contains('/') {
        return Err("file name is not a single component".into());
    }
    let _ = unlinkat(dir, tmp.as_str(), AtFlags::empty());
    write_via(dir, name, bytes, &tmp)
}

/// Unlike a single locked state writer, multiple CLI processes can issue
/// concurrently. Never unlink a different writer's temporary file.
pub(crate) fn write_unique_in_dir(dir: &OwnedFd, name: &str, bytes: &[u8]) -> Result<(), String> {
    if !single_component(name) {
        return Err("file name is not a single component".into());
    }
    let tmp = format!(".boopie-{}.tmp", crate::util::random_hex(16));
    write_via(dir, name, bytes, &tmp)
}

/// Publish a complete private file only if the destination is still absent.
/// Unlike rename, link never replaces a file created after preflight.
pub(crate) fn create_in_dir(dir: &OwnedFd, name: &str, bytes: &[u8]) -> Result<(), String> {
    if !single_component(name) {
        return Err("file name is not a single component".into());
    }
    let tmp = format!(".boopie-{}.tmp", crate::util::random_hex(16));
    write_temp(dir, bytes, &tmp)?;
    let result = rustix::fs::linkat(dir, tmp.as_str(), dir, name, AtFlags::empty())
        .map_err(|e| format!("cannot install a file {}", io_msg(e)));
    unlink_in_dir(dir, &tmp)?;
    result
}

fn write_via(dir: &OwnedFd, name: &str, bytes: &[u8], tmp: &str) -> Result<(), String> {
    write_temp(dir, bytes, tmp)?;
    renameat(dir, tmp, dir, name).map_err(|e| {
        let _ = unlinkat(dir, tmp, AtFlags::empty());
        format!("cannot replace a file {}", io_msg(e))
    })
}

fn write_temp(dir: &OwnedFd, bytes: &[u8], tmp: &str) -> Result<(), String> {
    let fd = openat(
        dir,
        tmp,
        flags(OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL),
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| format!("cannot create a file {}", io_msg(e)))?;
    let mut file = File::from(fd);
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write ({})", e.kind()));
    drop(file);
    if result.is_err() {
        let _ = unlinkat(dir, tmp, AtFlags::empty());
    }
    result
}

pub fn unlink_in_dir(dir: &OwnedFd, name: &str) -> Result<(), String> {
    if !single_component(name) {
        return Err("file name is not a single component".into());
    }
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => Ok(()),
        Err(err) if std::io::Error::from(err).kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot remove a file {}", io_msg(err))),
    }
}

pub fn list_names(dir: impl AsFd) -> Result<Vec<String>, String> {
    let mut listing =
        Dir::read_from(dir).map_err(|e| format!("cannot list a directory {}", io_msg(e)))?;
    let mut names = Vec::new();
    loop {
        match listing.next() {
            None => break,
            Some(Err(err)) => return Err(format!("cannot list a directory {}", io_msg(err))),
            Some(Ok(entry)) => {
                let bytes = entry.file_name().to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                let Ok(name) = std::str::from_utf8(bytes) else {
                    continue;
                };
                names.push(name.to_owned());
            }
        }
    }
    Ok(names)
}

fn single_component(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && name != "." && name != ".." && !name.contains('\0')
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::testutil::temp_dir;

    #[test]
    fn refuses_a_symlink_and_a_group_readable_file() {
        let root = temp_dir("safe");
        let dir = open_dir(&root).expect("dir");
        require_private_dir(&dir).expect("private");
        write_in_dir(&dir, "ok.json", b"{}").expect("write");
        match read_in_dir(&dir, "ok.json", 100).expect("read") {
            ReadFile::Bytes(b) => assert_eq!(b, b"{}"),
            other => panic!("expected bytes, got a skip or missing: {other:?}"),
        }

        let outside = root.join("outside");
        std::fs::write(&outside, b"secret-through-link").expect("outside");
        symlink(&outside, root.join("link.json")).expect("symlink");
        match read_in_dir(&dir, "link.json", 100).expect("read link") {
            ReadFile::Skip(_) => {}
            ReadFile::Bytes(b) => panic!("followed a symlink: {b:?}"),
            ReadFile::Missing => panic!("symlink looked missing"),
        }
        let raw = std::fs::read(root.join("link.json")).expect("std follows");
        assert_eq!(raw, b"secret-through-link");

        write_in_dir(&dir, "wide.json", b"{}").expect("write wide");
        std::fs::set_permissions(
            root.join("wide.json"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");
        assert!(matches!(
            read_in_dir(&dir, "wide.json", 100).expect("read wide"),
            ReadFile::Skip(_)
        ));

        write_in_dir(&dir, "big.json", b"0123456789").expect("write big");
        assert!(matches!(
            read_in_dir(&dir, "big.json", 4).expect("read big"),
            ReadFile::Skip(_)
        ));
    }

    #[test]
    fn create_never_replaces_an_existing_file() {
        let root = temp_dir("safe-create");
        let dir = open_dir(&root).expect("dir");
        create_in_dir(&dir, "file", b"first").expect("install");
        assert!(create_in_dir(&dir, "file", b"second").is_err());
        assert_eq!(std::fs::read(root.join("file")).expect("read"), b"first");
        assert_eq!(list_names(&dir).expect("names"), ["file"]);
    }

    #[test]
    fn write_replaces_a_symlink_without_following_it() {
        let root = temp_dir("safe-replace");
        let dir = open_dir(&root).expect("dir");
        require_private_dir(&dir).expect("private");
        let outside = root.join("outside");
        std::fs::write(&outside, b"kept").expect("outside");
        symlink(&outside, root.join("g.json")).expect("symlink");
        write_in_dir(&dir, "g.json", b"new").expect("replace");
        assert_eq!(std::fs::read(&outside).expect("target"), b"kept");
        match read_in_dir(&dir, "g.json", 100).expect("read") {
            ReadFile::Bytes(b) => assert_eq!(b, b"new"),
            _ => panic!("replacement was not a private file"),
        }
    }
}
