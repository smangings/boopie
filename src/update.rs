//! `boopie update`: replace the installed binaries with a signed release.
//!
//! A release publishes each binary on its own, `<binary>-v<version>-<target>`,
//! beside the per-target archives, `SHA256SUMS` over all of those files, and
//! `SHA256SUMS.sig`, a raw Ed25519 signature over `SHA256SUMS`. Nothing in `SHA256SUMS` is used until the signature checks
//! out against the release key. Each binary must then match its line, and
//! must report the release version when run with `--version`, before it is
//! renamed over the file it replaces. See *Install a release* in the README.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use sha2::{Digest, Sha256};

/// The release key this build trusts: `release/public-key.pem` as it was
/// when the binary was built. It holds no key until a maintainer runs
/// `scripts/release-keygen`.
pub const RELEASE_KEY_PEM: &str = include_str!("../release/public-key.pem");

/// Where releases are published. A release base serves
/// `<base>/latest/download/<file>` and `<base>/download/v<version>/<file>`.
pub const DEFAULT_RELEASES: &str = concat!(env!("CARGO_PKG_REPOSITORY"), "/releases");

pub const MANIFEST: &str = "SHA256SUMS";
pub const SIGNATURE: &str = "SHA256SUMS.sig";
/// The binaries a release publishes, as `<binary>-v<version>-<target>`.
pub const BINARIES: [&str; 2] = ["boopie", "aac-broker"];
/// The targets a release publishes.
pub const TARGETS: [&str; 4] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
];

/// The exit codes `boopie update` uses, the same numbers as the agent commands.
pub mod exit {
    pub const ERROR: u8 = 1;
    pub const USAGE: u8 = 2;
}

const MAX_MANIFEST: usize = 64 * 1024;
const MAX_SIGNATURE: usize = 1024;
const MAX_BINARY: usize = 256 * 1024 * 1024;
const MAX_KEY_FILE: u64 = 16 * 1024;
const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
/// DER `SubjectPublicKeyInfo` for Ed25519, up to the 32 key bytes.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_END: &str = "-----END PUBLIC KEY-----";

/// Why `boopie update` stopped, and the exit code to stop with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: exit::USAGE,
            message: message.into(),
        }
    }

    fn error(message: impl Into<String>) -> Self {
        Self {
            code: exit::ERROR,
            message: message.into(),
        }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::error(message)
    }
}

/// `boopie update [--check] [--version VERSION] [--key FILE] [--from URL]`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Options {
    /// Report whether a newer release is published; replace nothing.
    pub check: bool,
    /// This release rather than the latest one. It may be older.
    pub version: Option<Version>,
    /// A PEM public key to trust instead of the one built in.
    pub key: Option<PathBuf>,
    /// A release base other than [`DEFAULT_RELEASES`].
    pub from: Option<String>,
}

pub fn parse_args(words: &[String]) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut i = 0;
    while i < words.len() {
        let word = words[i].as_str();
        let (flag, inline) = match word.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value)),
            _ => (word, None),
        };
        match flag {
            "--check" if inline.is_none() => {
                if opts.check {
                    return Err("--check is given twice".into());
                }
                opts.check = true;
            }
            "--version" | "--key" | "--from" => {
                let value = match inline {
                    Some(value) => value.to_owned(),
                    None => {
                        i += 1;
                        words
                            .get(i)
                            .cloned()
                            .ok_or_else(|| format!("{flag} needs a value"))?
                    }
                };
                if value.is_empty() {
                    return Err(format!("{flag} needs a value"));
                }
                match flag {
                    "--version" if opts.version.is_none() => {
                        let bare = value.strip_prefix('v').unwrap_or(&value);
                        let version = Version::parse(bare).map_err(|_| {
                            "--version must be a release version such as 0.2.0".to_string()
                        })?;
                        if !version.build.is_empty() {
                            return Err("--version must not have build metadata (+...)".into());
                        }
                        opts.version = Some(version);
                    }
                    "--key" if opts.key.is_none() => opts.key = Some(PathBuf::from(value)),
                    "--from" if opts.from.is_none() => opts.from = Some(value),
                    _ => return Err(format!("{flag} is given twice")),
                }
            }
            _ => return Err("unexpected argument; see boopie --help".into()),
        }
        i += 1;
    }
    Ok(opts)
}

/// The release target this binary runs on, when releases publish one.
pub fn this_target() -> Option<&'static str> {
    let linux = cfg!(all(target_os = "linux", target_env = "gnu"));
    let macos = cfg!(target_os = "macos");
    match (std::env::consts::ARCH, linux, macos) {
        ("x86_64", true, _) => Some(TARGETS[0]),
        ("aarch64", true, _) => Some(TARGETS[1]),
        ("x86_64", _, true) => Some(TARGETS[2]),
        ("aarch64", _, true) => Some(TARGETS[3]),
        _ => None,
    }
}

/// The Ed25519 key in the one PEM `PUBLIC KEY` block in `text`. Text outside
/// the block is ignored. `Ok(None)` when there is no block.
pub fn parse_public_key(text: &str) -> Result<Option<VerifyingKey>, String> {
    if text.contains("PRIVATE KEY-----") {
        return Err("that is a private key; give the release public key".into());
    }
    let mut body: Option<String> = None;
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line == PEM_BEGIN {
            if inside || body.is_some() {
                return Err("more than one public key block".into());
            }
            inside = true;
            body = Some(String::new());
        } else if line == PEM_END {
            if !inside {
                return Err("a public key block ends before it begins".into());
            }
            inside = false;
        } else if inside && let Some(body) = body.as_mut() {
            body.push_str(line);
        }
    }
    if inside {
        return Err("the public key block has no end line".into());
    }
    let Some(body) = body else {
        return Ok(None);
    };
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|_| "the public key block is not base64".to_string())?;
    if der.len() != SPKI_PREFIX.len() + 32 || der[..SPKI_PREFIX.len()] != SPKI_PREFIX {
        return Err("the public key is not an Ed25519 key".into());
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&der[SPKI_PREFIX.len()..]);
    VerifyingKey::from_bytes(&bytes)
        .map(Some)
        .map_err(|_| "the public key is not a valid Ed25519 key".into())
}

/// The key `--key` names, or the one built in.
pub fn release_key(path: Option<&Path>) -> Result<VerifyingKey, Failure> {
    let Some(path) = path else {
        return match parse_public_key(RELEASE_KEY_PEM) {
            Ok(Some(key)) => Ok(key),
            Ok(None) => Err(Failure::usage(
                "this build has no release key; pass --key FILE with the release public key",
            )),
            Err(err) => Err(Failure::error(format!("the built-in release key: {err}"))),
        };
    };
    let file = std::fs::File::open(path)
        .map_err(|e| Failure::usage(format!("--key: cannot read the file ({})", e.kind())))?;
    let mut text = String::new();
    file.take(MAX_KEY_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| Failure::usage(format!("--key: cannot read the file ({})", e.kind())))?;
    if text.len() as u64 > MAX_KEY_FILE {
        return Err(Failure::usage(
            "--key: the file is too large for a public key",
        ));
    }
    match parse_public_key(&text) {
        Ok(Some(key)) => Ok(key),
        Ok(None) => Err(Failure::usage("--key: the file has no PUBLIC KEY block")),
        Err(err) => Err(Failure::usage(format!("--key: {err}"))),
    }
}

/// Check `signature` (64 raw bytes) over `manifest`.
pub fn verify(key: &VerifyingKey, manifest: &[u8], signature: &[u8]) -> Result<(), String> {
    let bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| format!("{SIGNATURE} is not a 64-byte Ed25519 signature"))?;
    key.verify_strict(manifest, &Signature::from_bytes(&bytes))
        .map_err(|_| format!("{MANIFEST}: the signature does not match the release key"))
}

/// One binary in a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub binary: &'static str,
    pub target: &'static str,
    pub file: String,
    pub sha256: [u8; 32],
}

/// A signed `SHA256SUMS`: every binary it lists has the same version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub version: Version,
    pub entries: Vec<Entry>,
}

impl Manifest {
    pub fn entry(&self, binary: &str, target: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.binary == binary && e.target == target)
    }
}

/// `sha256sum` output: `<64 hex>  <file>` per line. Lines for files that are
/// not `<binary>-v<version>-<target>`, such as the archives, are checked for
/// shape and then skipped.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| format!("{MANIFEST} is not UTF-8"))?;
    let mut version: Option<Version> = None;
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let bad = || format!("{MANIFEST} line {} is not `<sha256>  <file>`", n + 1);
        let (digest, rest) = line.split_at_checked(64).ok_or_else(bad)?;
        let digest = hex::decode(digest).map_err(|_| bad())?;
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&digest);
        let file = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .ok_or_else(bad)?;
        if !safe_file_name(file) {
            return Err(format!(
                "{MANIFEST} line {} names a file that is not a plain file name",
                n + 1
            ));
        }
        if !seen.insert(file) {
            return Err(format!("{MANIFEST} lists {file} twice"));
        }
        let Some((binary, raw_version, target)) = split_name(file) else {
            continue;
        };
        let parsed = Version::parse(raw_version)
            .map_err(|_| format!("{MANIFEST}: {file} does not name a release version"))?;
        match &version {
            Some(v) if *v != parsed => {
                return Err(format!("{MANIFEST} lists more than one version"));
            }
            Some(_) => {}
            None => version = Some(parsed),
        }
        entries.push(Entry {
            binary,
            target,
            file: file.to_owned(),
            sha256,
        });
    }
    let version = version.ok_or_else(|| format!("{MANIFEST} lists no boopie binary"))?;
    Ok(Manifest { version, entries })
}

fn safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn split_name(file: &str) -> Option<(&'static str, &str, &'static str)> {
    for binary in BINARIES {
        let Some(rest) = file
            .strip_prefix(binary)
            .and_then(|rest| rest.strip_prefix("-v"))
        else {
            continue;
        };
        for target in TARGETS {
            if let Some(version) = rest
                .strip_suffix(target)
                .and_then(|rest| rest.strip_suffix('-'))
            {
                return Some((binary, version, target));
            }
        }
    }
    None
}

/// What to do with the release that was offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Install,
    UpToDate,
    /// The latest release is older than this build, a pre-release or a
    /// build from source. Only `--version` installs an older one.
    LatestIsOlder,
}

/// With `--version`, the manifest must be for that version, and it is
/// installed even when it is older. Without it, only a newer release is.
pub fn decide(
    installed: &Version,
    pinned: Option<&Version>,
    offered: &Version,
) -> Result<Decision, String> {
    if let Some(pinned) = pinned {
        if pinned != offered {
            return Err(format!(
                "the release for {pinned} lists binaries for {offered}"
            ));
        }
        return Ok(Decision::Install);
    }
    Ok(match offered.cmp(installed) {
        std::cmp::Ordering::Greater => Decision::Install,
        std::cmp::Ordering::Equal => Decision::UpToDate,
        std::cmp::Ordering::Less => Decision::LatestIsOlder,
    })
}

/// `https`, or `http` to a loopback address (a local mirror, or a test).
pub fn allowed_url(url: &reqwest::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some_and(|h| !h.is_empty()),
        "http" => match url.host_str() {
            Some("localhost") => true,
            Some(host) => host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()),
            None => false,
        },
        _ => false,
    }
}

// Never downgrade HTTPS. A local HTTP mirror may redirect within its own
// origin (including port), but not to another service on the same machine.
fn allowed_redirect(previous: &reqwest::Url, next: &reqwest::Url) -> bool {
    next.username().is_empty()
        && next.password().is_none()
        && allowed_url(next)
        && (next.scheme() == "https" || previous.origin() == next.origin())
}

/// Downloads from one release base.
pub struct Releases {
    base: String,
    client: reqwest::Client,
}

impl Releases {
    pub fn new(base: &str) -> Result<Self, Failure> {
        let base = base.trim_end_matches('/');
        let url = reqwest::Url::parse(base)
            .map_err(|_| Failure::usage("--from must be an absolute URL"))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Failure::usage(
                "--from must not contain a user name or password",
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(Failure::usage("--from must not have a query or fragment"));
        }
        if !allowed_url(&url) {
            return Err(Failure::usage(
                "--from must be https://, or http:// to a loopback address",
            ));
        }
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .referer(false)
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if attempt
                    .previous()
                    .last()
                    .is_some_and(|previous| allowed_redirect(previous, attempt.url()))
                {
                    attempt.follow()
                } else {
                    attempt.error("unsafe redirect")
                }
            }))
            .user_agent(concat!("boopie/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| Failure::error("cannot start the HTTP client"))?;
        Ok(Self {
            base: base.to_owned(),
            client,
        })
    }

    /// `None` is the latest release.
    pub fn url(&self, release: Option<&Version>, file: &str) -> String {
        match release {
            None => format!("{}/latest/download/{file}", self.base),
            Some(version) => format!("{}/download/v{version}/{file}", self.base),
        }
    }

    async fn fetch(
        &self,
        release: Option<&Version>,
        file: &str,
        max: usize,
    ) -> Result<Vec<u8>, String> {
        let failed = |err: reqwest::Error| {
            let why = if err.is_timeout() {
                "timed out"
            } else if err.is_redirect() {
                "a redirect was refused"
            } else if err.is_connect() {
                "cannot connect"
            } else {
                "the request failed"
            };
            format!("cannot download {file} ({why})")
        };
        let mut response = self
            .client
            .get(self.url(release, file))
            .send()
            .await
            .map_err(failed)?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(match release {
                None => format!("{file}: not found; is a release published?"),
                Some(version) => format!("{file}: not found in release {version}"),
            });
        }
        if !status.is_success() {
            return Err(format!("cannot download {file} (HTTP {})", status.as_u16()));
        }
        if response
            .content_length()
            .is_some_and(|len| len > max as u64)
        {
            return Err(format!("{file} is larger than expected"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if body.len() + chunk.len() > max {
                return Err(format!("{file} is larger than expected"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// `SHA256SUMS`, checked against `key` before it is parsed.
    pub async fn manifest(
        &self,
        key: &VerifyingKey,
        release: Option<&Version>,
    ) -> Result<Manifest, String> {
        let manifest = self.fetch(release, MANIFEST, MAX_MANIFEST).await?;
        let signature = self.fetch(release, SIGNATURE, MAX_SIGNATURE).await?;
        verify(key, &manifest, &signature)?;
        parse_manifest(&manifest)
    }

    /// One binary, checked against its line in a verified manifest.
    pub async fn binary(&self, manifest: &Manifest, entry: &Entry) -> Result<Vec<u8>, String> {
        let bytes = self
            .fetch(Some(&manifest.version), &entry.file, MAX_BINARY)
            .await?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != entry.sha256 {
            return Err(format!(
                "{}: the download does not match {MANIFEST}",
                entry.file
            ));
        }
        Ok(bytes)
    }
}

/// A binary on this machine that an update replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub binary: &'static str,
    pub path: PathBuf,
    pub mode: u32,
}

/// `exe` (this `boopie`), and the `aac-broker` in the same directory when
/// there is one. Symlinks are resolved, so the file they point to is the
/// one replaced.
pub fn installed_binaries(exe: &Path) -> Result<Vec<Installed>, String> {
    let exe = std::fs::canonicalize(exe)
        .map_err(|e| format!("cannot find this binary ({})", e.kind()))?;
    let mut found = vec![installed("boopie", exe.clone())?];
    let dir = exe
        .parent()
        .ok_or_else(|| "this binary has no directory".to_string())?;
    match std::fs::canonicalize(dir.join("aac-broker")) {
        Ok(path) => found.push(installed("aac-broker", path)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot check for aac-broker beside this binary ({})",
                e.kind()
            ));
        }
    }
    Ok(found)
}

fn installed(binary: &'static str, path: PathBuf) -> Result<Installed, String> {
    let meta = std::fs::metadata(&path)
        .map_err(|e| format!("{}: cannot read ({})", path.display(), e.kind()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    // Keep the permission bits, never setuid or setgid, and always runnable
    // by the owner.
    let mut mode = meta.permissions().mode() & 0o777;
    if mode & 0o100 == 0 {
        mode = 0o755;
    }
    Ok(Installed { binary, path, mode })
}

/// A staged binary or backup link. Remove on drop unless renamed into
/// place or deliberately kept for manual recovery.
struct Staged {
    path: PathBuf,
    done: bool,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.done {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn stage(target: &Installed, bytes: &[u8]) -> Result<Staged, String> {
    let dir = target
        .path
        .parent()
        .ok_or_else(|| format!("{} has no directory", target.path.display()))?;
    let path = dir.join(format!(
        ".{}.update-{}",
        target.binary,
        crate::util::random_hex(8)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&path)
        .map_err(|e| format!("cannot write in {} ({})", dir.display(), e.kind()))?;
    let staged = Staged { path, done: false };
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write in {} ({})", dir.display(), e.kind()))?;
    drop(file);
    std::fs::set_permissions(&staged.path, std::fs::Permissions::from_mode(target.mode))
        .map_err(|e| format!("cannot set the mode in {} ({})", dir.display(), e.kind()))?;
    Ok(staged)
}

/// Run the staged file with `--version`. It must print `<binary> <version>`.
fn check_runs(staged: &Path, binary: &str, version: &Version) -> Result<(), String> {
    let mut tries = 0;
    let output = loop {
        let ran = Command::new(staged)
            .arg("--version")
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        match ran {
            // A thread elsewhere in this process may still hold the write
            // handle across a fork for a moment.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("cannot run the new {binary} ({})", e.kind())),
            Ok(output) => break output,
        }
    };
    let expected = format!("{binary} {version}");
    if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == expected {
        Ok(())
    } else {
        Err(format!(
            "the new {binary} does not report version {version}"
        ))
    }
}

/// What `run` did, as lines for stdout.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub lines: Vec<String>,
    /// The files replaced, when any were.
    pub replaced: Vec<PathBuf>,
}

/// The whole command. `exe` is this binary, `installed` its version, and
/// `target` the release target to download. Nothing is replaced unless
/// every binary to replace has been downloaded, checked against the signed
/// manifest, written beside its old file, and run.
pub async fn run(
    opts: &Options,
    key: &VerifyingKey,
    exe: &Path,
    installed: &Version,
    target: &str,
) -> Result<Report, Failure> {
    let releases = Releases::new(opts.from.as_deref().unwrap_or(DEFAULT_RELEASES))?;
    let manifest = releases.manifest(key, opts.version.as_ref()).await?;
    let offered = &manifest.version;
    let mut report = Report::default();
    match decide(installed, opts.version.as_ref(), offered)? {
        Decision::UpToDate => {
            report
                .lines
                .push(format!("boopie {installed} is up to date"));
            return Ok(report);
        }
        Decision::LatestIsOlder => {
            report.lines.push(format!(
                "the latest release is {offered}, older than this boopie {installed}; nothing changed"
            ));
            return Ok(report);
        }
        Decision::Install => {}
    }
    if opts.check {
        report.lines.push(format!(
            "boopie {offered} is available (installed: {installed})"
        ));
        return Ok(report);
    }

    let mut staged =
        stage_all(&releases, &manifest, exe, target)
            .await
            .map_err(|mut failure| {
                failure.message.push_str("; nothing was replaced");
                failure
            })?;
    // Replace the running updater last, so it can be retried on failure.
    staged.reverse();
    let mut replacements = staged
        .into_iter()
        .map(Replacement::prepare)
        .collect::<Result<Vec<_>, _>>()?;
    commit(&mut replacements, offered)?;
    for Replacement { found, .. } in replacements {
        report.replaced.push(found.path.clone());
        report.lines.push(format!(
            "installed {} {offered} at {}",
            found.binary,
            found.path.display()
        ));
    }
    Ok(report)
}

struct Replacement {
    found: Installed,
    new: Staged,
    previous: Staged,
}

impl Replacement {
    fn prepare((found, new): (Installed, Staged)) -> Result<Self, Failure> {
        let path = found.path.with_file_name(format!(
            ".{}.previous-{}",
            found.binary,
            crate::util::random_hex(8)
        ));
        std::fs::hard_link(&found.path, &path).map_err(|e| {
            Failure::error(format!(
                "cannot back up {} ({}); nothing was replaced",
                found.binary,
                e.kind()
            ))
        })?;
        Ok(Self {
            found,
            new,
            previous: Staged { path, done: false },
        })
    }
}

// All backups exist before the first rename. On failure, restore the
// committed prefix in reverse order. Never unlink the last copy of an old
// binary if recovery itself fails.
fn commit(files: &mut [Replacement], offered: &Version) -> Result<(), Failure> {
    for i in 0..files.len() {
        let file = &mut files[i];
        if let Err(err) = std::fs::rename(&file.new.path, &file.found.path) {
            let mut message = format!(
                "cannot replace {} ({}); original retained",
                file.found.binary,
                err.kind()
            );
            for old in files[..i].iter_mut().rev() {
                old.previous.done = true;
                match std::fs::rename(&old.previous.path, &old.found.path) {
                    Ok(()) => message.push_str(&format!("; rolled back {}", old.found.binary)),
                    Err(e) => message.push_str(&format!(
                        "; rollback failed ({}): {} remains at {offered}; original saved at {}",
                        e.kind(),
                        old.found.path.display(),
                        old.previous.path.display()
                    )),
                }
            }
            return Err(Failure::error(message));
        }
        file.new.done = true;
    }
    Ok(())
}

/// Download, check, write and run each binary to replace. Nothing is renamed.
async fn stage_all(
    releases: &Releases,
    manifest: &Manifest,
    exe: &Path,
    target: &str,
) -> Result<Vec<(Installed, Staged)>, Failure> {
    let offered = &manifest.version;
    let mut staged = Vec::new();
    for found in installed_binaries(exe)? {
        let entry = manifest.entry(found.binary, target).ok_or_else(|| {
            Failure::error(format!(
                "release {offered} has no {} for {target}",
                found.binary
            ))
        })?;
        let bytes = releases.binary(manifest, entry).await?;
        let file = stage(&found, &bytes)?;
        check_runs(&file.path, found.binary, offered)?;
        staged.push((found, file));
    }
    Ok(staged)
}

#[cfg(test)]
mod tests;
