//! The unix socket the approval page is served on.
//!
//! A supervisor may pass one already listening (`LISTEN_FDS`). Otherwise the
//! process binds [`SOCKET_VAR`] itself. This listener never uses TCP: the page
//! stays reachable only by whoever can open this socket.

use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, PathBuf};
use std::time::Duration;

/// Absolute path of the unix socket to bind when none was inherited.
pub const SOCKET_VAR: &str = "AAC_BROKER_SOCKET";
/// Octal mode for a socket this process binds. Unset means [`DEFAULT_SOCKET_MODE`].
pub const SOCKET_MODE_VAR: &str = "AAC_BROKER_SOCKET_MODE";
/// Owner and group can connect; other cannot.
pub const DEFAULT_SOCKET_MODE: u32 = 0o660;

/// `None` means the variable is unset. An empty value is an error, not the default.
pub fn parse_mode(raw: Option<&str>) -> Result<u32, String> {
    parse_mode_for(SOCKET_MODE_VAR, raw)
}

/// [`parse_mode`] for a mode read from `var`, which error messages name.
pub fn parse_mode_for(var: &str, raw: Option<&str>) -> Result<u32, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_SOCKET_MODE);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(format!("{var} is empty"));
    }
    let mode = u32::from_str_radix(raw, 8)
        .map_err(|_| format!("{var} must be an octal mode such as 660"))?;
    checked_mode(var, mode)
}

/// Bind `path`, replacing a leftover socket from a previous run. A symlink or
/// any other existing file is left in place and startup fails.
pub fn bind_socket(value: &str, mode: u32) -> Result<UnixListener, String> {
    bind_socket_for(SOCKET_VAR, SOCKET_MODE_VAR, value, mode)
}

/// [`bind_socket`] for a socket that is not the broker's. `label` names it
/// in errors.
pub fn bind_socket_as(label: &str, value: &str, mode: u32) -> Result<UnixListener, String> {
    bind_socket_for(label, label, value, mode)
}

/// [`bind_socket`] for a path read from `var` and a mode read from
/// `mode_var`. Error messages name those variables.
pub fn bind_socket_for(
    var: &str,
    mode_var: &str,
    value: &str,
    mode: u32,
) -> Result<UnixListener, String> {
    let mode = checked_mode(mode_var, mode)?;
    let path = check_absolute(var, value)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("{var}: has no directory"))?;
    match std::fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("{var}: directory must not be a symlink"));
        }
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(format!("{var}: parent is not a directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("{var}: directory does not exist"));
        }
        Err(e) => {
            return Err(format!("{var}: cannot use the directory ({})", e.kind()));
        }
    }
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => match UnixStream::connect(&path) {
            // Something is still accepting connections. Replacing the path
            // would strand that listener and let this process take its name.
            Ok(_) => {
                return Err(format!(
                    "{var}: already in use; refusing to replace a live socket"
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(&path).map_err(|e| {
                    format!("{var}: cannot replace the previous socket ({})", e.kind())
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "{var}: cannot check whether the socket is in use ({})",
                    e.kind()
                ));
            }
        },
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("{var}: refusing to replace a symlink"));
        }
        Ok(_) => {
            return Err(format!(
                "{var}: already exists and is not a socket; refusing to replace it"
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{var}: cannot stat ({})", e.kind())),
    }
    let listener =
        UnixListener::bind(&path).map_err(|e| format!("{var}: cannot bind ({})", e.kind()))?;
    if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)) {
        let _ = std::fs::remove_file(&path);
        return Err(format!("{var}: cannot set the socket mode ({})", e.kind()));
    }
    Ok(listener)
}

/// One existing directory: absolute, not a symlink, and not several paths
/// joined by `:`.
pub fn require_dir(name: &str, value: &str) -> Result<PathBuf, String> {
    if value.contains(':') {
        return Err(format!("{name} must name exactly one directory"));
    }
    let path = check_absolute(name, value)?;
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!("{name} must not be a symlink")),
        Ok(meta) if meta.is_dir() => Ok(path),
        Ok(_) => Err(format!("{name} is not a directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("{name} is not a directory"))
        }
        Err(e) => Err(format!("{name}: cannot stat ({})", e.kind())),
    }
}

/// `GET /healthz` over the unix socket. Require HTTP 200 and a writable log, even when
/// the body says the relay is down: restarting would not bring the relay back,
/// and it would drop approvals that are still waiting.
pub fn check_health(value: &str) -> Result<(), String> {
    check_health_for(SOCKET_VAR, value)
}

/// [`check_health`] for a socket path read from `var`.
pub fn check_health_for(var: &str, value: &str) -> Result<(), String> {
    let path = check_absolute(var, value)?;
    let mut stream =
        UnixStream::connect(&path).map_err(|e| format!("{var}: cannot connect ({})", e.kind()))?;
    let timeout = Duration::from_secs(2);
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("cannot time out the health check read ({})", e.kind()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("cannot time out the health check write ({})", e.kind()))?;
    stream
        .write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("cannot write the health check ({})", e.kind()))?;
    // HTTP/1.0 with close avoids chunk framing. The status line alone
    // isn't sufficient: a failed audit write makes the broker unhealthy.
    let mut response = Vec::new();
    stream
        .take(8193)
        .read_to_end(&mut response)
        .map_err(|e| format!("cannot read the health check ({})", e.kind()))?;
    if !http_status_ok(&response) {
        return Err("health check did not return HTTP 200".into());
    }
    let body = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|at| &response[at + 4..]);
    if response.len() > 8192
        || !body.is_some_and(|b| {
            b.split(|&c| c == b'\n')
                .any(|l| l == b"audit writable: yes")
        })
    {
        return Err("health check did not confirm a writable audit log".into());
    }
    Ok(())
}

fn http_status_ok(buf: &[u8]) -> bool {
    let line = match buf.windows(2).position(|w| w == b"\r\n") {
        Some(i) => &buf[..i],
        None => buf,
    };
    let mut parts = line.split(|&b| b == b' ');
    let version = parts.next();
    let status = parts.next();
    matches!(version, Some(b"HTTP/1.0" | b"HTTP/1.1")) && matches!(status, Some(b"200"))
}

fn checked_mode(var: &str, mode: u32) -> Result<u32, String> {
    // 0600..0666, owner read and write, no execute and no setuid/setgid/sticky.
    if mode & !0o666 != 0 || mode & 0o600 != 0o600 {
        return Err(format!(
            "{var} must be an octal mode from 600 to 666 with no execute bit"
        ));
    }
    Ok(mode)
}

fn check_absolute(name: &str, value: &str) -> Result<PathBuf, String> {
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!(
            "{name} must not be empty or contain control characters"
        ));
    }
    if value.ends_with('/') {
        return Err(format!("{name} must not end with /"));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!("{name} must be an absolute path"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{name} must not contain .."));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_defaults_and_rejects_loose_or_non_octal_values() {
        assert_eq!(parse_mode(None).expect("default"), 0o660);
        assert_eq!(parse_mode(Some("660")).expect("660"), 0o660);
        assert_eq!(parse_mode(Some("0660")).expect("0660"), 0o660);
        assert_eq!(parse_mode(Some(" 0666 ")).expect("0666"), 0o666);
        assert_eq!(parse_mode(Some("600")).expect("600"), 0o600);
        for bad in ["", "777", "670", "460", "66", "abc", "0o660", "8"] {
            assert!(parse_mode(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn binds_with_the_requested_mode_and_replaces_a_stale_socket() {
        let dir = crate::testutil::temp_dir("bind");
        let path = dir.join("web.sock");
        let path_s = path.to_str().expect("utf-8");
        drop(bind_socket(path_s, 0o600).expect("first bind"));
        let second = bind_socket(path_s, 0o660).expect("replace");
        let mode = std::fs::symlink_metadata(&path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o660);
        UnixStream::connect(&path).expect("connect");
        drop(second);
    }

    #[test]
    fn refuses_to_replace_a_live_socket() {
        let dir = crate::testutil::temp_dir("live");
        let path = dir.join("web.sock");
        let path_s = path.to_str().expect("utf-8");
        let listener = bind_socket(path_s, 0o660).expect("bind");
        let err = bind_socket(path_s, 0o660).expect_err("live");
        assert!(err.contains("already in use"), "{err}");
        assert!(
            path.symlink_metadata()
                .expect("meta")
                .file_type()
                .is_socket()
        );
        UnixStream::connect(&path).expect("the first listener is still there");
        drop(listener);
    }

    #[test]
    fn refuses_to_replace_anything_but_a_socket() {
        let dir = crate::testutil::temp_dir("occupy");
        let file = dir.join("web.sock");
        std::fs::write(&file, b"keep").expect("write");
        let err = bind_socket(file.to_str().expect("utf-8"), 0o660).expect_err("file");
        assert!(err.contains("not a socket"), "{err}");
        assert_eq!(std::fs::read(&file).expect("read"), b"keep");

        let real = dir.join("real.sock");
        drop(UnixListener::bind(&real).expect("real"));
        let link = dir.join("link.sock");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let err = bind_socket(link.to_str().expect("utf-8"), 0o660).expect_err("symlink");
        assert!(err.contains("symlink"), "{err}");
        assert!(
            link.symlink_metadata()
                .expect("meta")
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn refuses_a_symlink_directory_and_a_missing_one() {
        let dir = crate::testutil::temp_dir("symdir");
        let real = dir.join("real");
        std::fs::create_dir(&real).expect("mkdir");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let path = link.join("web.sock");
        let err = bind_socket(path.to_str().expect("utf-8"), 0o660).expect_err("dir symlink");
        assert!(err.contains("symlink"), "{err}");
        assert!(!real.join("web.sock").exists());

        let err = bind_socket("/no/such/aac-broker-dir/web.sock", 0o660).expect_err("missing");
        assert!(err.contains("does not exist"), "{err}");
    }

    #[test]
    fn rejects_relative_parent_and_trailing_slash_paths() {
        let err = bind_socket("web.sock", 0o660).expect_err("relative");
        assert!(err.contains("absolute"), "{err}");
        let err = bind_socket("/tmp/../web.sock", 0o660).expect_err("parent");
        assert!(err.contains(".."), "{err}");
        let err = bind_socket("/tmp/web.sock/", 0o660).expect_err("slash");
        assert!(err.contains("end with /"), "{err}");
        let err = bind_socket("0.0.0.0:8080", 0o660).expect_err("tcp");
        assert!(err.contains("absolute"), "{err}");
    }

    #[test]
    fn require_dir_accepts_only_a_real_directory() {
        let dir = crate::testutil::temp_dir("reqdir");
        let path = dir.to_str().expect("utf-8");
        assert_eq!(require_dir("STATE_DIRECTORY", path).expect("dir"), dir);

        let file = dir.join("file");
        std::fs::write(&file, b"x").expect("write");
        assert!(require_dir("STATE_DIRECTORY", file.to_str().expect("utf-8")).is_err());

        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).expect("symlink");
        let err = require_dir("STATE_DIRECTORY", link.to_str().expect("utf-8")).expect_err("link");
        assert!(err.contains("symlink"), "{err}");

        assert!(require_dir("STATE_DIRECTORY", "relative").is_err());
        assert!(require_dir("STATE_DIRECTORY", "/tmp/../etc").is_err());
        assert!(require_dir("CREDENTIALS_DIRECTORY", "/a:/b").is_err());
        assert!(require_dir("STATE_DIRECTORY", "/no/such/aac-broker-state").is_err());
    }

    #[test]
    fn http_status_line_must_be_200() {
        assert!(http_status_ok(b"HTTP/1.1 200 OK\r\n"));
        assert!(http_status_ok(b"HTTP/1.0 200 OK\r\n"));
        assert!(!http_status_ok(b"HTTP/1.1 500 Internal Server Error\r\n"));
        assert!(!http_status_ok(b"HTTP/1.1 2000 OK\r\n"));
        assert!(!http_status_ok(b"HTTP/2 200\r\n"));
        assert!(!http_status_ok(b""));
        assert!(!http_status_ok(b"not http"));
    }

    #[test]
    fn healthcheck_reads_the_status_and_audit_state() {
        let dir = crate::testutil::temp_dir("health");
        let path = dir.join("web.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.0 200 OK\r\n\r\nrelay connected: no\naudit writable: yes\n")
                .expect("write");
        });
        check_health(path.to_str().expect("utf-8"))
            .expect("200 is healthy even when the relay is down");

        let path = dir.join("down.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .expect("write");
        });
        let err = check_health(path.to_str().expect("utf-8")).expect_err("503");
        assert!(err.contains("200"), "{err}");
    }
}
