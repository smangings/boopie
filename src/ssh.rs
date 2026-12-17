//! The SSH pieces boopie needs to hold a key and sign with it.
//!
//! - ed25519 public keys, their `SHA256:` fingerprints, and signatures.
//! - Unencrypted OpenSSH private keys, as `ssh-keygen -t ed25519 -N ''` writes them.
//! - The data an SSH client asks an agent to sign for a public-key login.
//! - `session-bind@openssh.com`, which names the host the login is for.
//! - SSHSIG, the signature `ssh-keygen -Y sign` makes and git stores.
//! - The agent protocol's message framing.
//!
//! Only ed25519 is supported, for the keys boopie holds and for the host
//! keys it matches. Nothing here logs, and no error includes key material.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// The one key type boopie signs with and matches host keys by.
pub const ED25519: &str = "ssh-ed25519";

/// Byte strings in the SSH wire format: a big-endian u32 length, then bytes.
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn rest(&self) -> &'a [u8] {
        self.buf
    }

    pub fn u8(&mut self) -> Result<u8, &'static str> {
        let (&first, rest) = self.buf.split_first().ok_or("truncated")?;
        self.buf = rest;
        Ok(first)
    }

    pub fn u32(&mut self) -> Result<u32, &'static str> {
        if self.buf.len() < 4 {
            return Err("truncated");
        }
        let (head, rest) = self.buf.split_at(4);
        self.buf = rest;
        Ok(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
    }

    pub fn bool(&mut self) -> Result<bool, &'static str> {
        Ok(self.u8()? != 0)
    }

    pub fn string(&mut self) -> Result<&'a [u8], &'static str> {
        let len = usize::try_from(self.u32()?).map_err(|_| "truncated")?;
        if self.buf.len() < len {
            return Err("truncated");
        }
        let (head, rest) = self.buf.split_at(len);
        self.buf = rest;
        Ok(head)
    }

    pub fn utf8(&mut self) -> Result<&'a str, &'static str> {
        std::str::from_utf8(self.string()?).map_err(|_| "not UTF-8")
    }
}

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.buf.push(value);
        self
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.u8(u8::from(value))
    }

    pub fn string(&mut self, bytes: &[u8]) -> &mut Self {
        // Every caller bounds its input far below 4 GiB.
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.u32(len);
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// An ed25519 public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    key: [u8; 32],
}

impl PublicKey {
    /// The wire blob: `string "ssh-ed25519"`, `string key`.
    pub fn from_blob(blob: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader::new(blob);
        let kind = r.string().map_err(|_| "not an SSH public key")?;
        if kind != ED25519.as_bytes() {
            return Err("not an ssh-ed25519 key");
        }
        let key = r.string().map_err(|_| "not an SSH public key")?;
        if !r.is_empty() {
            return Err("not an SSH public key");
        }
        let key: [u8; 32] = key.try_into().map_err(|_| "not an ssh-ed25519 key")?;
        VerifyingKey::from_bytes(&key).map_err(|_| "not an ssh-ed25519 key")?;
        Ok(Self { key })
    }

    /// `ssh-ed25519 AAAA... [comment]`, as in a `.pub` file or `known_hosts`.
    pub fn parse_line(line: &str) -> Result<Self, &'static str> {
        let mut parts = line.split_ascii_whitespace();
        let kind = parts
            .next()
            .ok_or("must be an ssh-ed25519 public key line")?;
        let b64 = parts
            .next()
            .ok_or("must be an ssh-ed25519 public key line")?;
        if kind != ED25519 || b64.len() > 128 {
            return Err("must be an ssh-ed25519 public key line");
        }
        let blob = STANDARD
            .decode(b64)
            .map_err(|_| "must be an ssh-ed25519 public key line")?;
        Self::from_blob(&blob)
    }

    pub fn from_bytes(key: [u8; 32]) -> Result<Self, &'static str> {
        VerifyingKey::from_bytes(&key).map_err(|_| "not an ssh-ed25519 key")?;
        Ok(Self { key })
    }

    pub fn blob(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(ED25519.as_bytes()).string(&self.key);
        w.into_bytes()
    }

    /// `ssh-ed25519 AAAA... comment`. An empty comment is left off.
    pub fn line(&self, comment: &str) -> String {
        let b64 = STANDARD.encode(self.blob());
        if comment.is_empty() {
            format!("{ED25519} {b64}")
        } else {
            format!("{ED25519} {b64} {comment}")
        }
    }

    /// `SHA256:` and the unpadded base64 of the blob's SHA-256, as
    /// `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(self.blob()))
        )
    }

    /// Check an SSH signature blob (`string "ssh-ed25519"`, `string sig`)
    /// over `data`.
    pub fn verify(&self, signature: &[u8], data: &[u8]) -> Result<(), &'static str> {
        let mut r = Reader::new(signature);
        let kind = r.string().map_err(|_| "not an SSH signature")?;
        if kind != ED25519.as_bytes() {
            return Err("not an ssh-ed25519 signature");
        }
        let raw = r.string().map_err(|_| "not an SSH signature")?;
        if !r.is_empty() {
            return Err("not an SSH signature");
        }
        let raw: [u8; 64] = raw.try_into().map_err(|_| "not an ssh-ed25519 signature")?;
        let key = VerifyingKey::from_bytes(&self.key).map_err(|_| "not an ssh-ed25519 key")?;
        key.verify_strict(data, &Signature::from_bytes(&raw))
            .map_err(|_| "the signature does not verify")
    }
}

const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
/// An ed25519 key file is about 400 bytes.
pub const MAX_PRIVATE_KEY_TEXT: usize = 4096;

/// An ed25519 private key. The key material is wiped on drop.
pub struct PrivateKey {
    signing: SigningKey,
}

impl PrivateKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// An unencrypted OpenSSH private key, as `ssh-keygen -t ed25519 -N ''`
    /// writes it. An error never includes the key text.
    pub fn parse_openssh(text: &str) -> Result<Self, &'static str> {
        const SHAPE: &str = "not an unencrypted OpenSSH ed25519 private key";
        if text.len() > MAX_PRIVATE_KEY_TEXT {
            return Err(SHAPE);
        }
        let body = text
            .trim()
            .strip_prefix(OPENSSH_BEGIN)
            .and_then(|rest| rest.strip_suffix(OPENSSH_END))
            .ok_or(SHAPE)?;
        let compact: Zeroizing<String> =
            Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect());
        let raw = Zeroizing::new(STANDARD.decode(compact.as_bytes()).map_err(|_| SHAPE)?);
        let rest = raw.strip_prefix(OPENSSH_MAGIC).ok_or(SHAPE)?;
        let mut r = Reader::new(rest);
        let cipher = r.string().map_err(|_| SHAPE)?;
        let kdf = r.string().map_err(|_| SHAPE)?;
        let _kdf_options = r.string().map_err(|_| SHAPE)?;
        if cipher != b"none" || kdf != b"none" {
            return Err("the private key is encrypted; give boopie an unencrypted key");
        }
        if r.u32().map_err(|_| SHAPE)? != 1 {
            return Err(SHAPE);
        }
        let public = PublicKey::from_blob(r.string().map_err(|_| SHAPE)?).map_err(|_| SHAPE)?;
        let private = r.string().map_err(|_| SHAPE)?;
        if !r.is_empty() {
            return Err(SHAPE);
        }
        let mut p = Reader::new(private);
        let check1 = p.u32().map_err(|_| SHAPE)?;
        let check2 = p.u32().map_err(|_| SHAPE)?;
        if check1 != check2 || p.string().map_err(|_| SHAPE)? != ED25519.as_bytes() {
            return Err(SHAPE);
        }
        let public_again = p.string().map_err(|_| SHAPE)?;
        let pair = p.string().map_err(|_| SHAPE)?;
        let _comment = p.string().map_err(|_| SHAPE)?;
        let padding = p.rest();
        if public_again != public.key.as_slice()
            || pair.len() != 64
            || pair[32..] != public.key
            || padding.len() >= 8
            || padding
                .iter()
                .enumerate()
                .any(|(i, b)| usize::from(*b) != i + 1)
        {
            return Err(SHAPE);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&pair[..32]);
        let key = Self::from_seed(&seed);
        if key.public() != public {
            return Err(SHAPE);
        }
        Ok(key)
    }

    /// The OpenSSH file text for this key. Used by tests and to check a
    /// round trip; boopie never writes a private key.
    pub fn to_openssh(&self, comment: &str) -> Zeroizing<String> {
        let public = self.public();
        let mut pair = Zeroizing::new([0u8; 64]);
        pair[..32].copy_from_slice(&self.signing.to_bytes());
        pair[32..].copy_from_slice(&public.key);
        let check = u32::from_be_bytes([public.key[0], public.key[1], public.key[2], 7]);
        let mut private = Writer::new();
        private
            .u32(check)
            .u32(check)
            .string(ED25519.as_bytes())
            .string(&public.key)
            .string(pair.as_slice())
            .string(comment.as_bytes());
        let mut pad = 1u8;
        while !private.len().is_multiple_of(8) {
            private.u8(pad);
            pad += 1;
        }
        let private = Zeroizing::new(private.into_bytes());
        let mut outer = Writer::new();
        outer.buf.extend_from_slice(OPENSSH_MAGIC);
        outer
            .string(b"none")
            .string(b"none")
            .string(b"")
            .u32(1)
            .string(&public.blob())
            .string(&private);
        let outer = Zeroizing::new(outer.into_bytes());
        let b64 = Zeroizing::new(STANDARD.encode(outer.as_slice()));
        let mut text = Zeroizing::new(String::new());
        text.push_str(OPENSSH_BEGIN);
        text.push('\n');
        for chunk in b64.as_bytes().chunks(70) {
            text.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            text.push('\n');
        }
        text.push_str(OPENSSH_END);
        text.push('\n');
        text
    }

    pub fn public(&self) -> PublicKey {
        PublicKey {
            key: self.signing.verifying_key().to_bytes(),
        }
    }

    /// An SSH signature blob over `data`: `string "ssh-ed25519"`, `string sig`.
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let signature = self.signing.sign(data);
        let mut w = Writer::new();
        w.string(ED25519.as_bytes()).string(&signature.to_bytes());
        w.into_bytes()
    }
}

/// `SSH_MSG_USERAUTH_REQUEST`.
const USERAUTH_REQUEST: u8 = 50;
const METHOD_PUBLICKEY: &str = "publickey";
const METHOD_HOSTBOUND: &str = "publickey-hostbound-v00@openssh.com";

/// What an SSH client asks an agent to sign for a public-key login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserAuth {
    pub session_id: Vec<u8>,
    pub user: String,
    pub key_blob: Vec<u8>,
    /// Set by `publickey-hostbound-v00@openssh.com`: the server's host key.
    pub host_key: Option<Vec<u8>>,
}

/// Parse sign-request data as an SSH user-authentication request, the way
/// OpenSSH's agent does before it applies a destination rule.
pub fn parse_userauth(data: &[u8]) -> Result<UserAuth, &'static str> {
    const SHAPE: &str = "not an SSH public-key login request";
    let mut r = Reader::new(data);
    let session_id = r.string().map_err(|_| SHAPE)?;
    if session_id.is_empty() || session_id.len() > 64 {
        return Err(SHAPE);
    }
    if r.u8().map_err(|_| SHAPE)? != USERAUTH_REQUEST {
        return Err(SHAPE);
    }
    let user = r.utf8().map_err(|_| SHAPE)?;
    if r.string().map_err(|_| SHAPE)? != b"ssh-connection" {
        return Err(SHAPE);
    }
    let method = r.utf8().map_err(|_| SHAPE)?;
    let hostbound = match method {
        METHOD_PUBLICKEY => false,
        METHOD_HOSTBOUND => true,
        _ => return Err(SHAPE),
    };
    if !r.bool().map_err(|_| SHAPE)? {
        return Err(SHAPE);
    }
    if r.string().map_err(|_| SHAPE)? != ED25519.as_bytes() {
        return Err("only ssh-ed25519 logins are signed");
    }
    let key_blob = r.string().map_err(|_| SHAPE)?.to_vec();
    let host_key = if hostbound {
        Some(r.string().map_err(|_| SHAPE)?.to_vec())
    } else {
        None
    };
    if !r.is_empty() {
        return Err(SHAPE);
    }
    if !valid_user(user) {
        return Err("the login user name is not 1-64 of A-Z a-z 0-9 . _ - @");
    }
    Ok(UserAuth {
        session_id: session_id.to_vec(),
        user: user.to_string(),
        key_blob,
        host_key,
    })
}

/// A login user name boopie will show and match.
pub fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// The extension OpenSSH 8.9 and later send before they ask for a login
/// signature: the host key, the session ID, the host's signature over that
/// ID, and whether this hop is only forwarding the agent.
pub const SESSION_BIND: &str = "session-bind@openssh.com";
/// Forwarding hops plus the final login on one agent connection.
pub const MAX_BINDS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub host_key: Vec<u8>,
    pub session_id: Vec<u8>,
    pub signature: Vec<u8>,
    pub forwarding: bool,
}

impl Bind {
    /// The bytes after the extension name.
    pub fn parse(payload: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not a session-bind message";
        let mut r = Reader::new(payload);
        let host_key = r.string().map_err(|_| SHAPE)?.to_vec();
        let session_id = r.string().map_err(|_| SHAPE)?.to_vec();
        let signature = r.string().map_err(|_| SHAPE)?.to_vec();
        let forwarding = r.bool().map_err(|_| SHAPE)?;
        if !r.is_empty()
            || host_key.len() > 4096
            || session_id.is_empty()
            || session_id.len() > 64
            || signature.len() > 4096
        {
            return Err(SHAPE);
        }
        Ok(Self {
            host_key,
            session_id,
            signature,
            forwarding,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(&self.host_key)
            .string(&self.session_id)
            .string(&self.signature)
            .bool(self.forwarding);
        w.into_bytes()
    }

    /// The host key, if the host's signature over the session ID checks out.
    /// Only ed25519 host keys are matched.
    pub fn verified_host(&self) -> Result<PublicKey, &'static str> {
        let host =
            PublicKey::from_blob(&self.host_key).map_err(|_| "the host key is not ssh-ed25519")?;
        host.verify(&self.signature, &self.session_id)
            .map_err(|_| "the host's signature over the session does not verify")?;
        Ok(host)
    }
}

const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
const SSHSIG_VERSION: u32 = 1;
pub const SSHSIG_HASH: &str = "sha512";
const SIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SIG_END: &str = "-----END SSH SIGNATURE-----";

/// True when sign-request data is an SSHSIG to-be-signed blob, as
/// `ssh-keygen -Y sign` sends to an agent.
pub fn is_sshsig(data: &[u8]) -> bool {
    data.starts_with(SSHSIG_MAGIC)
}

/// What the key signs for an SSHSIG: the magic, the namespace, an empty
/// reserved field, the hash name, and the SHA-512 of the message.
pub fn sshsig_signed_data(namespace: &str, message: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.buf.extend_from_slice(SSHSIG_MAGIC);
    w.string(namespace.as_bytes())
        .string(b"")
        .string(SSHSIG_HASH.as_bytes())
        .string(&Sha512::digest(message));
    w.into_bytes()
}

/// The armored signature `ssh-keygen -Y sign` writes, given the signature
/// over [`sshsig_signed_data`].
pub fn sshsig_armor(public: &PublicKey, namespace: &str, signature: &[u8]) -> String {
    let mut w = Writer::new();
    w.buf.extend_from_slice(SSHSIG_MAGIC);
    w.u32(SSHSIG_VERSION)
        .string(&public.blob())
        .string(namespace.as_bytes())
        .string(b"")
        .string(SSHSIG_HASH.as_bytes())
        .string(signature);
    let b64 = STANDARD.encode(w.into_bytes());
    let mut text = String::from(SIG_BEGIN);
    text.push('\n');
    for chunk in b64.as_bytes().chunks(70) {
        text.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        text.push('\n');
    }
    text.push_str(SIG_END);
    text.push('\n');
    text
}

/// The agent protocol (draft-miller-ssh-agent): each message is a u32
/// length, a type byte, and its contents.
pub mod agent {
    use std::io::{Read, Write};

    pub const FAILURE: u8 = 5;
    pub const SUCCESS: u8 = 6;
    pub const REQUEST_IDENTITIES: u8 = 11;
    pub const IDENTITIES_ANSWER: u8 = 12;
    pub const SIGN_REQUEST: u8 = 13;
    pub const SIGN_RESPONSE: u8 = 14;
    pub const EXTENSION: u8 = 27;
    /// The largest message read, as OpenSSH's agent allows.
    pub const MAX_MESSAGE: usize = 256 * 1024;

    /// One message, or `None` at a clean end of stream.
    pub fn read_message(r: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
        let mut len = [0u8; 4];
        match r.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let len = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
        if len == 0 || len > MAX_MESSAGE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "agent message length",
            ));
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body)?;
        Ok(Some(body))
    }

    pub fn write_message(w: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
        let len = u32::try_from(body.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "agent message length")
        })?;
        w.write_all(&len.to_be_bytes())?;
        w.write_all(body)?;
        w.flush()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn host_bind(seed: u8, session_id: &[u8], forwarding: bool) -> Bind {
        let host = PrivateKey::from_seed(&[seed; 32]);
        Bind {
            host_key: host.public().blob(),
            session_id: session_id.to_vec(),
            signature: host.sign(session_id),
            forwarding,
        }
    }

    fn userauth(session_id: &[u8], user: &str, key: &PublicKey, host: Option<&[u8]>) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(session_id)
            .u8(USERAUTH_REQUEST)
            .string(user.as_bytes())
            .string(b"ssh-connection")
            .string(if host.is_some() {
                METHOD_HOSTBOUND.as_bytes()
            } else {
                METHOD_PUBLICKEY.as_bytes()
            })
            .bool(true)
            .string(ED25519.as_bytes())
            .string(&key.blob());
        if let Some(host) = host {
            w.string(host);
        }
        w.into_bytes()
    }

    #[test]
    fn a_private_key_round_trips_and_signs_what_its_public_key_verifies() {
        let key = PrivateKey::from_seed(&[7; 32]);
        let text = key.to_openssh("example");
        let back = PrivateKey::parse_openssh(&text).expect("parse");
        assert_eq!(back.public(), key.public());
        let sig = back.sign(b"data");
        key.public().verify(&sig, b"data").expect("verify");
        assert!(key.public().verify(&sig, b"other").is_err());
        let crlf = text.replace('\n', "\r\n");
        assert!(PrivateKey::parse_openssh(&crlf).is_ok());
        let line = key.public().line("example");
        assert!(line.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
        assert_eq!(PublicKey::parse_line(&line).expect("line"), key.public());
        assert!(key.public().fingerprint().starts_with("SHA256:"));
        assert_eq!(key.public().fingerprint().len(), 7 + 43);
    }

    #[test]
    fn a_damaged_or_encrypted_private_key_is_refused_without_its_text() {
        let key = PrivateKey::from_seed(&[9; 32]);
        let text = key.to_openssh("");
        let body: String = text
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .concat();
        let mut raw = STANDARD.decode(&body).expect("b64");
        let wrap =
            |raw: &[u8]| format!("{OPENSSH_BEGIN}\n{}\n{OPENSSH_END}\n", STANDARD.encode(raw));
        // ciphername "none" -> "aes1"
        let at = OPENSSH_MAGIC.len() + 4;
        raw[at..at + 4].copy_from_slice(b"aes1");
        let err = PrivateKey::parse_openssh(&wrap(&raw))
            .err()
            .expect("encrypted");
        assert!(err.contains("encrypted"), "{err}");
        raw[at..at + 4].copy_from_slice(b"none");
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        let err = PrivateKey::parse_openssh(&wrap(&raw))
            .err()
            .expect("bad padding");
        for case in [
            String::new(),
            "ssh-ed25519 AAAA".to_string(),
            text.replace(OPENSSH_END, ""),
            format!("{}{}", text.as_str(), "A".repeat(MAX_PRIVATE_KEY_TEXT)),
        ] {
            assert!(PrivateKey::parse_openssh(&case).is_err());
        }
        assert!(!err.contains(&body[..20]));
    }

    #[test]
    fn public_key_lines_must_be_ed25519() {
        assert!(PublicKey::parse_line("ssh-rsa AAAAB3NzaC1yc2E host").is_err());
        assert!(PublicKey::parse_line("ssh-ed25519").is_err());
        assert!(PublicKey::parse_line("ssh-ed25519 !!!").is_err());
        let key = PrivateKey::from_seed(&[3; 32]).public();
        // A blob that says ed25519 but is under another type word.
        let line = key.line("").replacen("ssh-ed25519", "ssh-dss", 1);
        assert!(PublicKey::parse_line(&line).is_err());
    }

    #[test]
    fn userauth_requests_parse_both_publickey_methods() {
        let key = PrivateKey::from_seed(&[1; 32]).public();
        let plain = parse_userauth(&userauth(b"sid", "deploy", &key, None)).expect("plain");
        assert_eq!(plain.user, "deploy");
        assert_eq!(plain.session_id, b"sid");
        assert_eq!(plain.key_blob, key.blob());
        assert_eq!(plain.host_key, None);
        let host = PrivateKey::from_seed(&[2; 32]).public().blob();
        let bound = parse_userauth(&userauth(b"sid", "git", &key, Some(&host))).expect("bound");
        assert_eq!(bound.host_key, Some(host));

        let mut trailing = userauth(b"sid", "deploy", &key, None);
        trailing.push(0);
        assert!(parse_userauth(&trailing).is_err());
        assert!(parse_userauth(&userauth(b"sid", "a b", &key, None)).is_err());
        assert!(parse_userauth(&userauth(b"", "deploy", &key, None)).is_err());
        assert!(parse_userauth(&sshsig_signed_data("git", b"x")).is_err());
        assert!(parse_userauth(b"").is_err());
    }

    #[test]
    fn a_session_bind_verifies_only_with_the_host_signature() {
        let bind = host_bind(5, b"session-1", false);
        let parsed = Bind::parse(&bind.encode()).expect("parse");
        assert_eq!(parsed, bind);
        let host = parsed.verified_host().expect("verified");
        assert_eq!(host.blob(), bind.host_key);

        let mut forged = bind.clone();
        forged.session_id = b"session-2".to_vec();
        assert!(forged.verified_host().is_err());
        let mut other = bind.clone();
        other.host_key = PrivateKey::from_seed(&[6; 32]).public().blob();
        assert!(other.verified_host().is_err());
        assert!(Bind::parse(b"\0\0\0\x01").is_err());
    }

    #[test]
    fn sshsig_covers_the_namespace_and_the_message_digest() {
        let data = sshsig_signed_data("git", b"tree 0\n\nsubject\n");
        assert!(is_sshsig(&data));
        assert!(!is_sshsig(b"\0\0\0\x20"));
        assert_ne!(data, sshsig_signed_data("file", b"tree 0\n\nsubject\n"));
        let key = PrivateKey::from_seed(&[4; 32]);
        let armored = sshsig_armor(&key.public(), "git", &key.sign(&data));
        assert!(armored.starts_with("-----BEGIN SSH SIGNATURE-----\nU1NIU0lH"));
        assert!(armored.ends_with("-----END SSH SIGNATURE-----\n"));
        assert!(
            armored
                .lines()
                .all(|line| line.len() <= 70 || line.starts_with("-----"))
        );
    }

    /// `ssh-keygen` reads boopie's key file, boopie reads `ssh-keygen`'s,
    /// fingerprints agree, and `ssh-keygen -Y verify` accepts boopie's
    /// SSHSIG. Skipped when OpenSSH is not installed.
    #[test]
    fn openssh_tools_agree_with_these_encodings() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};
        if Command::new("ssh-keygen")
            .arg("-?")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("ssh-keygen is not installed; skipped");
            return;
        }
        let dir = crate::testutil::temp_dir("ssh-interop");
        let made = dir.join("made");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "made", "-f"])
            .arg(&made)
            .status()
            .expect("ssh-keygen");
        assert!(status.success());
        let text = std::fs::read_to_string(&made).expect("key");
        let public_line = std::fs::read_to_string(made.with_extension("pub")).expect("pub");
        let key = PrivateKey::parse_openssh(&text).expect("ssh-keygen's key");
        assert_eq!(
            key.public(),
            PublicKey::parse_line(&public_line).expect("pub")
        );
        let listed = Command::new("ssh-keygen")
            .arg("-lf")
            .arg(made.with_extension("pub"))
            .output()
            .expect("fingerprint");
        assert!(String::from_utf8_lossy(&listed.stdout).contains(&key.public().fingerprint()));

        let ours = PrivateKey::from_seed(&[8; 32]);
        let path = dir.join("ours");
        std::fs::write(&path, ours.to_openssh("ours").as_bytes()).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let derived = Command::new("ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(&path)
            .output()
            .expect("derive");
        assert!(derived.status.success(), "{derived:?}");
        assert_eq!(
            PublicKey::parse_line(&String::from_utf8_lossy(&derived.stdout)).expect("line"),
            ours.public()
        );

        let message = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nsubject\n";
        let signature = ours.sign(&sshsig_signed_data("git", message));
        std::fs::write(
            dir.join("msg.sig"),
            sshsig_armor(&ours.public(), "git", &signature),
        )
        .expect("sig");
        std::fs::write(
            dir.join("allowed"),
            format!("signer {}\n", ours.public().line("")),
        )
        .expect("allowed");
        let verify = |namespace: &str, body: &[u8]| {
            use std::io::Write;
            let mut child = Command::new("ssh-keygen")
                .args(["-Y", "verify", "-I", "signer", "-n", namespace, "-f"])
                .arg(dir.join("allowed"))
                .arg("-s")
                .arg(dir.join("msg.sig"))
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("verify");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(body)
                .expect("stdin");
            child.wait().expect("wait").success()
        };
        assert!(verify("git", message));
        assert!(!verify("file", message));
        assert!(!verify("git", b"another message"));
    }

    #[test]
    fn agent_frames_round_trip_and_cap_their_length() {
        let mut buf = Vec::new();
        agent::write_message(&mut buf, &[agent::REQUEST_IDENTITIES]).expect("write");
        let mut r = buf.as_slice();
        assert_eq!(
            agent::read_message(&mut r).expect("read"),
            Some(vec![agent::REQUEST_IDENTITIES])
        );
        assert_eq!(agent::read_message(&mut r).expect("eof"), None);
        let huge = (agent::MAX_MESSAGE as u32 + 1).to_be_bytes();
        assert!(agent::read_message(&mut huge.as_slice()).is_err());
        assert!(agent::read_message(&mut [0u8, 0, 0, 0].as_slice()).is_err());
    }
}
