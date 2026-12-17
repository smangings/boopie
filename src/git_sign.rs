//! `boopie -Y sign`: sign git commits and tags with a key boopie holds.
//!
//! git runs `gpg.ssh.program` as `<program> -Y sign -n git -f <key> [-U]
//! <file>` and reads `<file>.sig`. With `gpg.ssh.program` set to `boopie`,
//! boopie sends the public key, the repository's name, and the payload to
//! the console. The console checks the key's `repos`, asks for approval when
//! the entry says so, signs, and returns the armored signature. The private
//! key never leaves the console.
//!
//! Every other `-Y` operation (`verify`, `find-principals`,
//! `check-novalidate`, ...) runs `ssh-keygen` with the same arguments, so
//! `git log --show-signature` keeps working.
//!
//! The repository's name is `host/path`, from `BOOPIE_GIT_REPO` or the
//! `origin` remote. It is the requester's word: a commit does not name its
//! repository. A user name or token in the remote URL is dropped here and
//! never sent.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::agent_api::{Decision, GIT_SIGN_ROUTE, GitSignReply, GitSignRequest, MAX_GIT_PAYLOAD};
use crate::agent_cli::{self, AgentEnv, call_proxy, exit, refused, session_setup};
use crate::ssh::PublicKey;

/// Overrides the repository name taken from the `origin` remote.
pub const REPO_VAR: &str = "BOOPIE_GIT_REPO";
/// The `ssh-keygen` that verify and the other `-Y` operations run.
pub const KEYGEN_VAR: &str = "BOOPIE_SSH_KEYGEN";
/// The namespace git signs in. No other is signed.
pub const NAMESPACE: &str = "git";
/// Longer than the console waits for an approval.
const SIGN_WAIT: Duration = Duration::from_secs(240);
const MAX_REPO: usize = 200;

/// `-Y sign` with its options, or another `-Y` operation to hand on.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Sign {
        namespace: String,
        key_file: String,
        file: String,
    },
    PassThrough,
}

/// Parse the arguments after `boopie`, which start with `-Y`.
pub fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut op = None;
    let mut namespace = None;
    let mut key_file = None;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let mut value = || {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg {
            "-Y" => op = Some(value()?),
            "-n" => namespace = Some(value()?),
            "-f" => key_file = Some(value()?),
            "-O" => {
                let option = value()?;
                if option != "hashalg=sha512" && op.as_deref() == Some("sign") {
                    return Err(format!(
                        "-O {option} is not supported; boopie signs with sha512"
                    ));
                }
            }
            "-U" | "-q" => {}
            "-" => files.push(arg.to_string()),
            _ if arg.starts_with('-') => {
                if op.as_deref() == Some("sign") {
                    return Err(format!("unknown option {arg}"));
                }
            }
            _ => files.push(arg.to_string()),
        }
        i += 1;
    }
    match op.as_deref() {
        Some("sign") => {}
        Some(_) => return Ok(Parsed::PassThrough),
        None => return Err("-Y needs an operation".into()),
    }
    let namespace = namespace.ok_or("-Y sign needs -n git")?;
    if namespace != NAMESPACE {
        return Err(format!("boopie signs only for git (-n {NAMESPACE})"));
    }
    let key_file = key_file.ok_or("-Y sign needs -f <public key file>")?;
    let [file] = <[String; 1]>::try_from(files).map_err(|_| "-Y sign signs exactly one file")?;
    Ok(Parsed::Sign {
        namespace,
        key_file,
        file,
    })
}

/// `boopie -Y ...`. Returns the exit code.
pub fn main(args: &[OsString], env: &AgentEnv) -> u8 {
    let mut words = Vec::with_capacity(args.len());
    for arg in args {
        let Some(word) = arg.to_str() else {
            return pass_through(args);
        };
        words.push(word.to_string());
    }
    match parse_args(&words) {
        Ok(Parsed::PassThrough) => pass_through(args),
        Ok(Parsed::Sign {
            namespace,
            key_file,
            file,
        }) => match sign(env, &namespace, &key_file, &file) {
            Ok(()) => exit::OK,
            Err((code, message)) => {
                let _ = writeln!(std::io::stderr(), "boopie: {message}");
                code
            }
        },
        Err(message) => {
            eprintln!("boopie: {message}");
            exit::USAGE
        }
    }
}

/// Run `ssh-keygen` with the same arguments and return its exit code.
fn pass_through(args: &[OsString]) -> u8 {
    let program = std::env::var_os(KEYGEN_VAR)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "ssh-keygen".into());
    match Command::new(&program).args(args).status() {
        Ok(status) => crate::run::child_exit_code(status),
        Err(err) => {
            eprintln!("boopie: cannot run ssh-keygen ({})", err.kind());
            crate::run::start_failure_code(err.kind())
        }
    }
}

fn sign(env: &AgentEnv, namespace: &str, key_file: &str, file: &str) -> Result<(), (u8, String)> {
    let public = read_public_key(Path::new(key_file)).map_err(|e| (exit::USAGE, e))?;
    let payload = if file == "-" {
        read_capped(&mut std::io::stdin().lock())
    } else {
        std::fs::File::open(file)
            .map_err(|e| format!("cannot read {file} ({})", e.kind()))
            .and_then(|mut f| read_capped(&mut f))
    }
    .map_err(|e| (exit::ERROR, e))?;
    let repo = repo_name().map_err(|e| (exit::USAGE, e))?;
    let (url, token) = session_setup(env)?;
    let request = GitSignRequest {
        public_key: STANDARD.encode(public.blob()),
        namespace: namespace.to_string(),
        repo,
        payload: STANDARD.encode(&payload),
    };
    let body = serde_json::to_vec(&request).map_err(|_| (exit::ERROR, "cannot encode".into()))?;
    let reply = call_proxy(
        &url,
        "POST",
        GIT_SIGN_ROUTE,
        Some(&token),
        Some(&body),
        SIGN_WAIT,
    )
    .map_err(|e| (exit::ERROR, e.message().to_string()))?;
    if reply.status != 200 {
        return Err(sign_refused(&reply, &url, &token));
    }
    let signed: GitSignReply = serde_json::from_slice(&reply.body).map_err(|_| {
        (
            exit::ERROR,
            "the proxy reply is not a signature".to_string(),
        )
    })?;
    if !signed
        .signature
        .starts_with("-----BEGIN SSH SIGNATURE-----\n")
    {
        return Err((exit::ERROR, "the proxy reply is not a signature".into()));
    }
    if file == "-" {
        std::io::stdout()
            .write_all(signed.signature.as_bytes())
            .map_err(|e| {
                (
                    exit::ERROR,
                    format!("cannot write the signature ({})", e.kind()),
                )
            })?;
        return Ok(());
    }
    write_signature(&format!("{file}.sig"), &signed.signature).map_err(|e| (exit::ERROR, e))
}

/// The exit code and message for a refused signature. The message is
/// the proxy's, with any copy of the token replaced.
pub(crate) fn sign_refused(reply: &agent_cli::Reply, url: &str, token: &str) -> (u8, String) {
    // A closed session and a policy denial share the same decision header.
    if reply.decision == Some(Decision::Denied)
        && let Ok(session) = agent_cli::fetch_session(url, token)
        && session.state != crate::agent_api::SessionState::Open
    {
        return (
            exit::USAGE,
            format!("the session is {}", session.state.as_str()),
        );
    }
    let (code, message) = match reply.decision {
        Some(Decision::Denied | Decision::ApprovalDenied | Decision::ApprovalTimeout) => (
            exit::DENIED,
            format!(
                "not signed ({}): {}",
                reply.decision.map_or("", Decision::as_str),
                reply.text()
            ),
        ),
        _ => refused(reply),
    };
    (code, message.replace(token, "[token]"))
}

/// The public key `-f` names. git writes `user.signingkey`'s `key::` form
/// to a file, or passes a `.pub` path.
fn read_public_key(path: &Path) -> Result<PublicKey, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(16 * 1024).read_to_string(&mut text))
        .map_err(|e| format!("cannot read the key file ({})", e.kind()))?;
    if text.contains("PRIVATE KEY") {
        text.clear();
        return Err("-f names a private key. boopie holds the private key; set \
user.signingkey to the public key (key::ssh-ed25519 ... or a .pub file)"
            .into());
    }
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .ok_or("the key file is empty")?;
    PublicKey::parse_line(line).map_err(|e| format!("the key file: {e}"))
}

fn read_capped(r: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    r.take(MAX_GIT_PAYLOAD as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read what to sign ({})", e.kind()))?;
    if buf.len() > MAX_GIT_PAYLOAD {
        return Err(format!(
            "what to sign is larger than {} KiB",
            MAX_GIT_PAYLOAD / 1024
        ));
    }
    Ok(buf)
}

fn write_signature(path: &str, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let nofollow = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0);
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(nofollow)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("cannot write {path} ({})", e.kind()))
}

/// `BOOPIE_GIT_REPO`, or the `origin` remote of the repository in the
/// current directory.
fn repo_name() -> Result<String, String> {
    if let Some(name) = std::env::var(REPO_VAR).ok().filter(|v| !v.is_empty()) {
        return if valid_repo(&name) {
            Ok(name)
        } else {
            Err(format!(
                "{REPO_VAR} must be host/path, such as example.com/team/project"
            ))
        };
    }
    let out = Command::new("git")
        .args(["remote", "get-url", "origin"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run git ({}); set {REPO_VAR}", e.kind()))?;
    let url = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(format!(
            "this repository has no origin remote; set {REPO_VAR}=host/path"
        ));
    }
    repo_from_url(&url).ok_or_else(|| {
        format!("cannot name this repository from its origin remote; set {REPO_VAR}=host/path")
    })
}

/// `host/path` for a remote URL, with the user, password, port, and a
/// trailing `.git` dropped. `git@example.com:team/project.git`,
/// `ssh://git@example.com:22/team/project`, and
/// `https://token@example.com/team/project.git` are all
/// `example.com/team/project`. A local path has no name.
pub fn repo_from_url(url: &str) -> Option<String> {
    let url = url.trim();
    let (authority, path) = if let Some((scheme, rest)) = url.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(
            scheme.as_str(),
            "ssh" | "git" | "http" | "https" | "git+ssh" | "ssh+git"
        ) {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = match host.split_once(':') {
            Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
            Some(_) => return None,
            None => host,
        };
        (host, path)
    } else {
        let (left, path) = url.split_once(':')?;
        if left.contains('/') {
            return None;
        }
        (left.rsplit_once('@').map_or(left, |(_, h)| h), path)
    };
    let host = authority.to_ascii_lowercase();
    let path = path.trim_matches('/');
    let path = path
        .strip_suffix(".git")
        .unwrap_or(path)
        .trim_end_matches('/');
    let name = format!("{host}/{path}");
    valid_repo(&name).then_some(name)
}

/// `host/path`: a lowercase hostname, then one or more path segments of
/// `A-Z a-z 0-9 . _ -`, none of them `.` or `..`. At most 200 characters.
pub fn valid_repo(name: &str) -> bool {
    let Some((host, path)) = name.split_once('/') else {
        return false;
    };
    name.len() <= MAX_REPO
        && valid_host(host)
        && path.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// A trust-file repo pattern: `*`, or `host/path` where `*` may stand for
/// any run of characters. At most 8 stars and 200 characters.
pub fn valid_repo_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let Some((host, path)) = pattern.split_once('/') else {
        return false;
    };
    pattern.len() <= MAX_REPO
        && pattern.bytes().filter(|b| *b == b'*').count() <= 8
        && !host.is_empty()
        && host.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'*')
        })
        && path.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'*'))
        })
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_string).collect()
    }

    #[test]
    fn git_s_signing_command_line_parses() {
        assert_eq!(
            parse_args(&words("-Y sign -n git -f /tmp/key -U /tmp/buffer")),
            Ok(Parsed::Sign {
                namespace: "git".into(),
                key_file: "/tmp/key".into(),
                file: "/tmp/buffer".into(),
            })
        );
        assert_eq!(
            parse_args(&words("-Y sign -n git -f k.pub -O hashalg=sha512 -")),
            Ok(Parsed::Sign {
                namespace: "git".into(),
                key_file: "k.pub".into(),
                file: "-".into(),
            })
        );
        for op in [
            "-Y verify -n git -f allowed -I who -s sig",
            "-Y find-principals -f allowed -s sig",
            "-Y check-novalidate -n git -s sig",
        ] {
            assert_eq!(parse_args(&words(op)), Ok(Parsed::PassThrough), "{op}");
        }
        for (line, want) in [
            ("-Y sign -n file -f k a", "only for git"),
            ("-Y sign -f k a", "-n git"),
            ("-Y sign -n git a", "-f"),
            ("-Y sign -n git -f k", "exactly one file"),
            ("-Y sign -n git -f k a b", "exactly one file"),
            ("-Y sign -n git -f k -O hashalg=sha256 a", "sha512"),
            ("-Y sign -n git -f k -x a", "unknown option"),
            ("-Y", "needs a value"),
        ] {
            let err = parse_args(&words(line)).expect_err(line);
            assert!(err.contains(want), "{line}: {err}");
        }
    }

    #[test]
    fn remote_urls_name_the_repository_without_credentials() {
        for (url, want) in [
            (
                "git@example.com:team/project.git",
                "example.com/team/project",
            ),
            (
                "ssh://git@example.com:22/team/project",
                "example.com/team/project",
            ),
            (
                "ssh://Example.COM/team/project.git/",
                "example.com/team/project",
            ),
            (
                "https://x-access-token:canary-token@example.com/team/project.git\n",
                "example.com/team/project",
            ),
            (
                "https://example.com/group/sub/project",
                "example.com/group/sub/project",
            ),
            ("example.com:team/project", "example.com/team/project"),
        ] {
            assert_eq!(repo_from_url(url).as_deref(), Some(want), "{url}");
        }
        for url in [
            "/srv/git/project.git",
            "./project",
            "file:///srv/git/project.git",
            "https://example.com/",
            "https://example.com/team/../project",
            "https://[::1]:22/team/project",
            "ssh://example.com/~user/project",
            "https://example.com/team/project?x=1",
        ] {
            assert_eq!(repo_from_url(url), None, "{url}");
        }
    }

    #[test]
    fn repo_names_and_patterns() {
        assert!(valid_repo("example.com/team/project"));
        assert!(!valid_repo("example.com"));
        assert!(!valid_repo("Example.com/team"));
        assert!(!valid_repo("example.com//team"));
        assert!(!valid_repo(&format!("example.com/{}", "a".repeat(200))));
        assert!(valid_repo_pattern("*"));
        assert!(valid_repo_pattern("example.com/team/*"));
        assert!(valid_repo_pattern("*.example.com/*"));
        assert!(!valid_repo_pattern("example.com"));
        assert!(!valid_repo_pattern("https://example.com/x"));
        assert!(!valid_repo_pattern("example.com/a/../b"));
        assert!(!valid_repo_pattern("example.com/*/*/*/*/*/*/*/*/*"));
    }

    #[test]
    fn a_private_key_file_is_refused_and_not_echoed() {
        let dir = crate::testutil::temp_dir("git-sign-key");
        let key = crate::ssh::PrivateKey::from_seed(&[5; 32]);
        let text = key.to_openssh("");
        std::fs::write(dir.join("id"), text.as_bytes()).expect("write");
        let err = read_public_key(&dir.join("id")).expect_err("private key");
        assert!(err.contains("public key"), "{err}");
        assert!(!err.contains("BEGIN"), "{err}");
        std::fs::write(dir.join("id.pub"), format!("{}\n", key.public().line("me"))).expect("pub");
        assert_eq!(
            read_public_key(&dir.join("id.pub")).expect("pub"),
            key.public()
        );
    }
}
