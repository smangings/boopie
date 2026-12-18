//! Git resolves the repository *after* launch (e.g. `git -C`, clone,
//! submodules). Interpose on Git's HTTPS transport at that point, before
//! the real remote helper can open a socket. No shell or generated scripts.

use std::env;
use std::fs::{self, DirBuilder};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const HELPER: &str = "git-remote-https";
const SETUP: &str = "cannot install the Git HTTPS guard";
const PROBE: &str = "boopie Git HTTPS guard\n";

/// The private exec directory holds only symlinks. Never put the proxy
/// URL, session or even a repository URL on disk.
pub(in crate::run) struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        // remove_dir_all unlinks symlinks, including links to directories,
        // without traversing them. This also covers partial setup failures.
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Guard {
    fn populate(&self, installation: &Path, exe: &Path) -> std::io::Result<()> {
        symlink(installation, self.0.join("installation"))?;
        symlink(exe, self.0.join(HELPER))?;
        // Git scripts find both sibling commands and support files through
        // GIT_EXEC_PATH. Don't put the unguarded installation on PATH.
        for entry in fs::read_dir(installation)? {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.as_bytes();
            if (bytes.starts_with(b"git-") || bytes == b"mergetools")
                && !bytes.starts_with(b"git-remote-http")
                && !bytes.starts_with(b"git-remote-ftp")
                && !matches!(bytes, b"git-http-fetch" | b"git-http-push")
            {
                symlink(entry.path(), self.0.join(name))?;
            }
        }
        Ok(())
    }

    pub(in crate::run) fn install(cmd: &mut Command) -> Result<Self, &'static str> {
        // Resolve from the trusted PATH, not from the checkout, an inherited
        // GIT_EXEC_PATH, or the private exec path of a nested invocation.
        let path = env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
        if env::split_paths(&path).any(|p| !p.is_absolute()) {
            return Err(SETUP);
        }
        let mut git = Command::new("git");
        git.env_clear().env("PATH", &path).current_dir("/");
        let output = bounded(git.arg("--exec-path"), 4096).ok_or(SETUP)?;
        let bytes = output.strip_suffix(b"\n").ok_or(SETUP)?;
        let installation = Path::new(std::ffi::OsStr::from_bytes(bytes));
        let exe = env::current_exe().map_err(|_| SETUP)?;
        if !installation.is_absolute() || bytes.contains(&b'\n') || !usable(installation, &exe) {
            return Err(SETUP);
        }
        // A fixed temp root avoids relative paths and PATH separators in TMPDIR.
        let dir = Path::new("/tmp").join(format!("boopie-git-{}", crate::util::random_hex(16)));
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| SETUP)?;
        let guard = Self(dir);
        guard.populate(installation, &exe).map_err(|_| SETUP)?;
        // Verify the actual Git installation dispatches to us. With no remote
        // arguments this probe can neither dial a host nor start the real helper.
        let probe = bounded(
            Command::new("git")
                .env_clear()
                .env("PATH", path)
                .current_dir("/")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_EXEC_PATH", &guard.0)
                .arg("remote-https"),
            PROBE.len() as u64,
        );
        if probe.as_deref() != Some(PROBE.as_bytes()) {
            return Err(SETUP);
        }
        // An insteadOf rule that switches transports must not get around
        // the guard by selecting SSH, plain HTTP or another remote helper.
        cmd.env("GIT_EXEC_PATH", &guard.0)
            .env("GIT_ALLOW_PROTOCOL", "https");
        Ok(guard)
    }
}

fn usable(installation: &Path, exe: &Path) -> bool {
    let Ok(own) = fs::metadata(exe) else {
        return false;
    };
    ["git", HELPER].iter().all(|name| {
        fs::metadata(installation.join(name)).is_ok_and(|m| {
            m.is_file() && m.mode() & 0o111 != 0 && (m.dev(), m.ino()) != (own.dev(), own.ino())
        })
    })
}

fn bounded(cmd: &mut Command, limit: u64) -> Option<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut bytes = Vec::new();
    let read = child.stdout.take()?.take(limit + 1).read_to_end(&mut bytes);
    if read.is_err() || bytes.len() as u64 > limit {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    child.wait().ok()?.success().then_some(bytes)
}

/// Git's machine format is scope NUL key NUL, with section and variable
/// names lowercased. Don't request values. Even a key can contain a secret.
fn permitted(data: &[u8], host: &str) -> bool {
    let mut fields = data.split(|b| *b == 0);
    let entries = super::entries(host);
    let mut expected = entries.iter();
    while let Some(scope) = fields.next() {
        if scope.is_empty() {
            return fields.next().is_none() && expected.next().is_none();
        }
        let Some(key) = fields.next() else {
            return false;
        };
        if key.is_empty() || !matches!(scope, b"command" | b"local" | b"worktree") {
            return false;
        }
        let sensitive = key.starts_with(b"http.")
            || key.starts_with(b"url.")
            || key.starts_with(b"credential.")
            || key == b"core.askpass"
            || (key.starts_with(b"remote.")
                && (key.ends_with(b".proxy")
                    || key.ends_with(b".proxyauthmethod")
                    || key.ends_with(b".vcs")));
        if sensitive
            && (scope != b"command"
                || !expected
                    .next()
                    .is_some_and(|(name, _)| key == name.as_bytes()))
        {
            return false;
        }
    }
    false
}

fn checked_helper() -> Option<PathBuf> {
    let dir = PathBuf::from(env::var_os("GIT_EXEC_PATH")?);
    let installation = fs::read_link(dir.join("installation")).ok()?;
    if !installation.is_absolute() || !usable(&installation, &env::current_exe().ok()?) {
        return None;
    }
    // Refuse a partially stripped environment rather than letting libcurl
    // connect directly. The adapter URL must stay in the environment only.
    let proxy = env::var("https_proxy").ok()?;
    let (password, port) = proxy
        .strip_prefix("http://boopie:")?
        .split_once("@127.0.0.1:")?;
    if proxy != env::var("HTTPS_PROXY").ok()?
        || password.len() != 64
        || !password.bytes().all(|byte| byte.is_ascii_hexdigit())
        || port.parse::<u16>().ok()? == 0
        || env::var_os("NO_PROXY").is_some()
        || env::var_os("no_proxy").is_some()
        || env::var_os("GIT_SSL_CAINFO")? != env::var_os("SSL_CERT_FILE")?
        || env::var_os("GIT_SSL_NO_VERIFY").is_some()
        || !env::args_os().nth(2)?.as_bytes().starts_with(b"https://")
    {
        return None;
    }
    let first = env::var("GIT_CONFIG_VALUE_0").ok()?;
    let host = first.strip_prefix("git@")?.strip_suffix(':')?;
    if !crate::console::proxy::valid_connect_name(host) {
        return None;
    }
    // Verify our own injected settings before allowing those command-scope
    // names. Additional -c settings, even duplicate keys, must not win.
    for (index, (key, value)) in super::entries(host).iter().enumerate() {
        if env::var(format!("GIT_CONFIG_KEY_{index}")).ok()? != *key
            || env::var(format!("GIT_CONFIG_VALUE_{index}")).ok()? != *value
        {
            return None;
        }
    }
    let config = bounded(
        Command::new(installation.join("git")).args([
            "config",
            "--includes",
            "--show-scope",
            "--null",
            "--name-only",
            "--list",
        ]),
        1024 * 1024,
    )?;
    permitted(&config, host).then(|| installation.join(HELPER))
}

pub fn git_remote_https() -> ExitCode {
    if env::args_os().len() == 1 {
        print!("{PROBE}");
        return ExitCode::SUCCESS;
    }
    if let Some(helper) = checked_helper() {
        let _ = Command::new(helper).args(env::args_os().skip(1)).exec();
    }
    eprintln!("boopie: Git HTTPS transport refused: conflicting or unreadable Git configuration");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_setup_unlinks_the_private_directory_not_the_installation() {
        let root = crate::testutil::temp_dir("git-guard");
        let installation = root.join("installed");
        let private = root.join("private");
        fs::create_dir(&installation).expect("installation");
        fs::create_dir(&private).expect("private");
        let support = installation.join("git-sh-setup");
        fs::write(&support, b"support").expect("support");
        // Force a link collision after installing the guard itself.
        fs::write(private.join("git-sh-setup"), b"").expect("collision");
        let guard = Guard(private.clone());
        assert!(guard.populate(&installation, &root.join("boopie")).is_err());
        assert!(private.join(HELPER).is_symlink());
        drop(guard);
        assert!(!private.exists());
        assert_eq!(fs::read(support).expect("original"), b"support");
    }

    #[test]
    fn incomplete_ambiguous_or_oversized_inspection_is_not_permission() {
        let host = "example.com";
        let own: String = super::super::entries(host)
            .into_iter()
            .map(|(key, _)| format!("command\0{key}\0"))
            .collect();
        assert!(permitted(own.as_bytes(), host));
        assert!(!permitted(own.trim_end_matches('\0').as_bytes(), host));
        for extra in [
            "local\0",
            "\0",
            "other\0key\0",
            "command\0http.sslverify\0",
            "worktree\0http.proxy\0",
        ] {
            assert!(!permitted(format!("{own}{extra}").as_bytes(), host));
        }
        assert!(bounded(Command::new("git").arg("--version"), 1).is_none());
    }
}
