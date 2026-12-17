//! Sealed credential files: a credential kept on disk encrypted to the host's
//! unseal key, and opened in memory each time it is read.
//!
//! Any credential file both binaries read can be supplied as `<name>.sealed`
//! instead of `<name>`. It is opened with `seal_key`, a private key in the same
//! credentials directory. The usual way to deliver that key is
//! `LoadCredentialEncrypted=` (systemd-creds, bound to the TPM), so the one
//! secret that opens the rest is not on disk in the clear either.
//!
//! Sealing uses only the public key, so it can happen on another machine, and
//! nothing that seals can read a value back. No command prints a value, and
//! nothing here puts a value or the private key in an error.
//!
//! The construction: an ephemeral X25519 key agrees a secret with the unseal
//! key, HKDF-SHA256 turns it into a ChaCha20-Poly1305 key and nonce, and the
//! credential's name is authenticated with the ciphertext, so a sealed file
//! opens only under the name it was sealed for.

use std::io::{IsTerminal, Read, Write};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::safe_file::{self, ReadFile};

/// The unseal key, in the credentials directory.
pub const KEY_FILE: &str = "seal_key";
/// A sealed credential is its plain name plus this suffix.
pub const SUFFIX: &str = ".sealed";
/// Largest value a sealed file may hold, the same as the largest credential
/// file the broker reads.
pub const MAX_VALUE: usize = 64 * 1024;

const KEY_PREFIX: &str = "boopie-seal-key-v1:";
const PUB_PREFIX: &str = "boopie-seal-pub-v1:";
const SEALED_PREFIX: &str = "boopie-sealed-v1:";
const INFO: &[u8] = b"boopie-sealed-v1";
const EPHEMERAL: usize = 32;
const TAG: usize = 16;
const MAX_KEY_FILE: u64 = 256;
/// Base64 of the largest value plus the ephemeral key and tag, and the header.
const MAX_SEALED: u64 = 96 * 1024;

/// The private half. It opens sealed files and never leaves this process.
pub struct SealKey(StaticSecret);

/// The public half. It seals, and is not a secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SealPub(PublicKey);

impl std::fmt::Debug for SealPub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.encode())
    }
}

impl SealKey {
    pub fn generate() -> Self {
        Self(StaticSecret::random_from_rng(OsRng))
    }

    /// `boopie-seal-key-v1:<64 hex>`, one trailing newline allowed. The
    /// error never quotes the content.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let bad = || format!("{KEY_FILE}: not a seal key (want {KEY_PREFIX}<64 hex>)");
        let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
        let text = one_line(text);
        let hex = text.strip_prefix(KEY_PREFIX).ok_or_else(bad)?;
        let mut raw = Zeroizing::new([0u8; 32]);
        if hex.len() != 64 || hex::decode_to_slice(hex, raw.as_mut()).is_err() {
            return Err(bad());
        }
        Ok(Self(StaticSecret::from(*raw)))
    }

    pub fn encode(&self) -> Zeroizing<String> {
        let raw = Zeroizing::new(self.0.to_bytes());
        Zeroizing::new(format!("{KEY_PREFIX}{}", hex::encode(&raw[..])))
    }

    /// Local state needs authenticity as well as secrecy: unlike `seal`,
    /// the public key alone must not let anyone create a valid file.
    pub(crate) fn state_cipher(&self, purpose: &[u8]) -> ChaCha20Poly1305 {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, self.0.as_bytes())
            .expand(purpose, key.as_mut())
            .expect("32 bytes fit in HKDF-SHA256");
        ChaCha20Poly1305::new(Key::from_slice(&*key))
    }

    pub fn public(&self) -> SealPub {
        SealPub(PublicKey::from(&self.0))
    }
}

impl SealPub {
    /// `boopie-seal-pub-v1:<64 hex>`. A private key given here is refused
    /// without being repeated.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = one_line(text.trim());
        if text.starts_with(KEY_PREFIX) {
            return Err(
                "that is the private seal key; seal with the public key (boopie-seal-pub-v1:...)"
                    .into(),
            );
        }
        let bad = || format!("not a public seal key (want {PUB_PREFIX}<64 hex>)");
        let hex = text.strip_prefix(PUB_PREFIX).ok_or_else(bad)?;
        let mut raw = [0u8; 32];
        if hex.len() != 64 || hex::decode_to_slice(hex, &mut raw).is_err() {
            return Err(bad());
        }
        Ok(Self(PublicKey::from(raw)))
    }

    pub fn encode(&self) -> String {
        format!("{PUB_PREFIX}{}", hex::encode(self.0.as_bytes()))
    }

    /// 16 hex characters that name this key in a sealed file and in errors.
    /// Taken from the public key, so it says nothing about the private one.
    pub fn key_id(&self) -> String {
        hex::encode(&Sha256::digest(self.0.as_bytes())[..8])
    }
}

fn one_line(text: &str) -> &str {
    let text = text.strip_suffix('\n').unwrap_or(text);
    text.strip_suffix('\r').unwrap_or(text)
}

/// The rules every sealed name follows: a credential file name, not already
/// sealed, and not the unseal key itself.
pub fn check_name(name: &str) -> Result<(), String> {
    if name.ends_with(SUFFIX) {
        return Err(format!("{name}: name the credential without {SUFFIX}"));
    }
    if name == KEY_FILE {
        return Err(format!(
            "{KEY_FILE} cannot be sealed or used as a credential"
        ));
    }
    if !crate::secrets::valid_name(name) {
        return Err(format!(
            "{name}: a credential name is 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
        ));
    }
    Ok(())
}

fn aad(key_id: &str, name: &str) -> Vec<u8> {
    format!("{SEALED_PREFIX}{key_id}:{name}").into_bytes()
}

fn cipher(
    shared: &[u8; 32],
    ephemeral: &[u8; 32],
    recipient: &[u8; 32],
) -> (ChaCha20Poly1305, Nonce) {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral);
    salt[32..].copy_from_slice(recipient);
    let mut okm = Zeroizing::new([0u8; 44]);
    // 44 bytes is far below HKDF-SHA256's limit, so expand cannot fail.
    let _ = Hkdf::<Sha256>::new(Some(&salt), shared).expand(INFO, okm.as_mut());
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&okm[..32]));
    (cipher, *Nonce::from_slice(&okm[32..]))
}

/// Seal `value` for `to`, bound to `name`. One line of text with a trailing
/// newline. The value is not in it in any readable form.
pub fn seal(to: &SealPub, name: &str, value: &[u8]) -> Result<String, String> {
    check_name(name)?;
    if value.is_empty() || value.len() > MAX_VALUE {
        return Err(format!("the value must be 1 to {MAX_VALUE} bytes"));
    }
    let ephemeral = StaticSecret::random_from_rng(OsRng);
    let ephemeral_pub = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&to.0);
    if !shared.was_contributory() {
        return Err("not a usable public seal key".into());
    }
    let (cipher, nonce) = cipher(shared.as_bytes(), ephemeral_pub.as_bytes(), to.0.as_bytes());
    let key_id = to.key_id();
    let aad = aad(&key_id, name);
    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: value,
                aad: &aad,
            },
        )
        .map_err(|_| "cannot seal the value".to_string())?;
    let mut payload = Vec::with_capacity(EPHEMERAL + sealed.len());
    payload.extend_from_slice(ephemeral_pub.as_bytes());
    payload.extend_from_slice(&sealed);
    Ok(format!(
        "{SEALED_PREFIX}{key_id}:{}\n",
        STANDARD.encode(payload)
    ))
}

/// Open a sealed file's content as `name` with `key`. `file` names the file
/// in errors. No error quotes the content, the value, or the key.
pub fn open(
    key: &SealKey,
    name: &str,
    sealed: &[u8],
    file: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let bad = || format!("{file}: not a sealed credential");
    let text = std::str::from_utf8(sealed).map_err(|_| bad())?;
    let rest = one_line(text).strip_prefix(SEALED_PREFIX).ok_or_else(bad)?;
    let (key_id, body) = rest.split_once(':').ok_or_else(bad)?;
    if key_id.len() != 16
        || !key_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(bad());
    }
    let ours = key.public();
    let our_id = ours.key_id();
    if key_id != our_id {
        return Err(format!(
            "{file}: sealed for key {key_id}, and {KEY_FILE} is key {our_id}"
        ));
    }
    let payload = STANDARD.decode(body).map_err(|_| bad())?;
    if payload.len() <= EPHEMERAL + TAG || payload.len() > EPHEMERAL + TAG + MAX_VALUE {
        return Err(bad());
    }
    let mut ephemeral = [0u8; 32];
    ephemeral.copy_from_slice(&payload[..EPHEMERAL]);
    let shared = key.0.diffie_hellman(&PublicKey::from(ephemeral));
    let not_open =
        || format!("{file}: does not open with {KEY_FILE} (sealed for another name, or changed)");
    if !shared.was_contributory() {
        return Err(not_open());
    }
    let (cipher, nonce) = cipher(shared.as_bytes(), &ephemeral, ours.0.as_bytes());
    let aad = aad(key_id, name);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &payload[EPHEMERAL..],
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| not_open())
}

/// Refuse a plain credential file that holds sealed text. Sending it as the
/// value would put ciphertext upstream; the file should be named `.sealed`.
pub fn refuse_sealed_text(name: &str, bytes: &[u8]) -> Result<(), String> {
    if bytes.starts_with(SEALED_PREFIX.as_bytes()) {
        return Err(format!(
            "{name}: holds a sealed credential; name the file {name}{SUFFIX}"
        ));
    }
    Ok(())
}

/// Read `name` from `dir` when it is supplied sealed.
///
/// `Ok(None)` when there is no `<name>.sealed`: the caller reads the plain
/// file as before. Otherwise both files present, a sealed file or `seal_key`
/// that is not a private regular file owned by this user, a missing key, a
/// key for another seal, or a file that does not open, is an error that names
/// the file and not its content.
pub fn read_if_sealed(dir: &Path, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let file = format!("{name}{SUFFIX}");
    match std::fs::symlink_metadata(dir.join(&file)) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{file}: cannot stat ({})", err.kind())),
    }
    check_name(name)?;
    if std::fs::symlink_metadata(dir.join(name)).is_ok() {
        return Err(format!("{name} and {file} both exist; keep one"));
    }
    let fd = safe_file::open_dir(dir).map_err(|e| format!("credentials directory: {e}"))?;
    let sealed =
        match safe_file::read_in_dir(&fd, &file, MAX_SEALED).map_err(|e| format!("{file}: {e}"))? {
            ReadFile::Bytes(bytes) => bytes,
            ReadFile::Missing => return Ok(None),
            ReadFile::Skip(why) => return Err(format!("{file}: refused ({why})")),
        };
    let key = match safe_file::read_in_dir(&fd, KEY_FILE, MAX_KEY_FILE)
        .map_err(|e| format!("{KEY_FILE}: {e}"))?
    {
        ReadFile::Bytes(bytes) => SealKey::parse(&Zeroizing::new(bytes))?,
        ReadFile::Missing => {
            return Err(format!("{KEY_FILE}: missing, and {file} needs it"));
        }
        ReadFile::Skip(why) => return Err(format!("{KEY_FILE}: refused ({why})")),
    };
    open(&key, name, &sealed, &file).map(Some)
}

/// Exit codes for the sealing commands, the same meaning as the agent CLI.
pub mod exit {
    pub const OK: u8 = 0;
    pub const ERROR: u8 = 1;
    pub const USAGE: u8 = 2;
}

/// True for the commands [`command`] runs.
pub fn is_command(word: &str) -> bool {
    matches!(word, "seal-key" | "seal-pub" | "seal" | "reseal")
}

/// Run a sealing command against real stdin, stdout, and stderr.
pub fn command(program: &str, name: &str, args: &[String]) -> u8 {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let io = Io {
        stdin_tty: stdin.is_terminal(),
        stdout_tty: stdout.is_terminal(),
        creds: std::env::var_os("CREDENTIALS_DIRECTORY").map(Into::into),
    };
    let mut out = stdout.lock();
    let mut err = std::io::stderr().lock();
    run(
        program,
        name,
        args,
        &io,
        &mut stdin.lock(),
        &mut out,
        &mut err,
    )
}

/// What a sealing command may see of its process, so tests can supply it.
pub struct Io {
    pub stdin_tty: bool,
    pub stdout_tty: bool,
    pub creds: Option<std::path::PathBuf>,
}

/// One sealing command. Values come only from stdin, never an argument, and
/// no command writes a value or the private key to stderr.
pub fn run(
    program: &str,
    name: &str,
    args: &[String],
    io: &Io,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    match run_inner(name, args, io, stdin, stdout, stderr) {
        Ok(()) => exit::OK,
        Err((code, msg)) => {
            let _ = writeln!(stderr, "{program}: {msg}");
            code
        }
    }
}

type Failure = (u8, String);

fn usage(msg: &str) -> Failure {
    (exit::USAGE, msg.to_owned())
}

fn failed(msg: String) -> Failure {
    (exit::ERROR, msg)
}

fn run_inner(
    name: &str,
    args: &[String],
    io: &Io,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<(), Failure> {
    match name {
        "seal-key" => {
            if !args.is_empty() {
                return Err(usage("seal-key takes no arguments"));
            }
            if io.stdout_tty {
                return Err(usage(
                    "refusing to print a private key to a terminal: redirect stdout",
                ));
            }
            let key = SealKey::generate();
            write_line(stdout, key.encode().as_str())?;
            writeln!(stderr, "{}", key.public().encode())
                .map_err(|_| failed("cannot write the public key to stderr".into()))
        }
        "seal-pub" => {
            if !args.is_empty() {
                return Err(usage(
                    "seal-pub takes no arguments; the private key is on stdin",
                ));
            }
            if io.stdin_tty {
                return Err(usage("pipe the private key in on stdin"));
            }
            let raw = read_stdin(stdin, MAX_KEY_FILE as usize)?;
            let key = SealKey::parse(&raw)
                .map_err(|_| failed("stdin is not a private seal key".into()))?;
            write_line(stdout, &key.public().encode())
        }
        "seal" | "reseal" => {
            let (to, cred) = parse_to(args)?;
            check_name(&cred).map_err(|e| usage(&e))?;
            if io.stdin_tty {
                return Err(usage(if name == "seal" {
                    "pipe the value in on stdin; it is not read from a terminal"
                } else {
                    "pipe the sealed file in on stdin"
                }));
            }
            let value = if name == "seal" {
                read_stdin(stdin, MAX_VALUE)?
            } else {
                let sealed = read_stdin(stdin, MAX_SEALED as usize)?;
                let key = reseal_key(io)?;
                open(&key, &cred, &sealed, &format!("{cred}{SUFFIX}")).map_err(failed)?
            };
            if value.is_empty() {
                return Err(usage("the value on stdin is empty"));
            }
            let text = seal(&to, &cred, &value).map_err(failed)?;
            stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush())
                .map_err(|_| failed("cannot write the sealed file to stdout".into()))
        }
        _ => Err(usage("unknown command")),
    }
}

fn parse_to(args: &[String]) -> Result<(SealPub, String), Failure> {
    let mut to = None;
    let mut cred = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| usage("--to needs a public key"))?;
                if to.is_some() {
                    return Err(usage("--to given twice"));
                }
                to = Some(SealPub::parse(value).map_err(|e| usage(&e))?);
                i += 2;
            }
            word if word.starts_with('-') => return Err(usage("unknown option")),
            word => {
                if cred.is_some() {
                    return Err(usage("give exactly one credential name"));
                }
                cred = Some(word.to_owned());
                i += 1;
            }
        }
    }
    match (to, cred) {
        (Some(to), Some(cred)) => Ok((to, cred)),
        (None, _) => Err(usage("--to <public key> is required")),
        (_, None) => Err(usage("give the credential name, for example ntfy_token")),
    }
}

fn reseal_key(io: &Io) -> Result<SealKey, Failure> {
    let dir = io
        .creds
        .as_deref()
        .ok_or_else(|| usage("CREDENTIALS_DIRECTORY is not set; reseal reads seal_key there"))?;
    read_key(dir).map_err(failed)
}

pub(crate) fn read_key(dir: &Path) -> Result<SealKey, String> {
    let fd = safe_file::open_dir(dir).map_err(|e| format!("CREDENTIALS_DIRECTORY: {e}"))?;
    match safe_file::read_in_dir(&fd, KEY_FILE, MAX_KEY_FILE)
        .map_err(|e| format!("{KEY_FILE}: {e}"))?
    {
        ReadFile::Bytes(bytes) => SealKey::parse(&Zeroizing::new(bytes)),
        ReadFile::Missing => Err(format!("{KEY_FILE}: missing")),
        ReadFile::Skip(why) => Err(format!("{KEY_FILE}: refused ({why})")),
    }
}

fn read_stdin(stdin: &mut dyn Read, max: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut buf = Zeroizing::new(Vec::new());
    stdin
        .take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| failed(format!("cannot read stdin ({})", e.kind())))?;
    if buf.len() > max {
        return Err(usage(&format!("stdin is larger than {max} bytes")));
    }
    Ok(buf)
}

fn write_line(stdout: &mut dyn Write, line: &str) -> Result<(), Failure> {
    writeln!(stdout, "{line}")
        .and_then(|()| stdout.flush())
        .map_err(|_| failed("cannot write to stdout".into()))
}

#[cfg(test)]
mod tests;
