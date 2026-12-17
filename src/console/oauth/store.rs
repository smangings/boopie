//! A private, authenticated snapshot. Neither a public sealing key nor
//! write access to the state directory suffices to mint a new grant.

use std::os::fd::OwnedFd;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{ChaCha20Poly1305, aead::AeadInPlace};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{OAUTH_FILE, StoredGrant};
use crate::safe_file::{self, ReadFile};

const VERSION: u32 = 1;
const MAX_FILE: u64 = 2 * 1024 * 1024;
const PURPOSE: &[u8] = b"boopie-oauth-grants-v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    key_id: String,
    nonce: [u8; 12],
    ciphertext: String,
}

pub(super) struct Store {
    dir: OwnedFd,
    key_id: String,
    cipher: ChaCha20Poly1305,
}

impl Store {
    pub(super) fn load(
        dir: OwnedFd,
        creds: &Path,
        configured: bool,
    ) -> Result<(Option<Self>, Vec<StoredGrant>), String> {
        let file = safe_file::read_in_dir(&dir, OAUTH_FILE, MAX_FILE)
            .map_err(|e| format!("{OAUTH_FILE}: {e}"))?;
        if matches!(file, ReadFile::Missing) && !configured {
            return Ok((None, Vec::new()));
        }
        let key = crate::sealed::read_key(creds)?;
        let store = Self {
            dir,
            key_id: key.public().key_id(),
            cipher: key.state_cipher(PURPOSE),
        };
        let grants = match file {
            ReadFile::Missing => Vec::new(),
            ReadFile::Skip(why) => return Err(format!("{OAUTH_FILE}: refused ({why})")),
            ReadFile::Bytes(bytes) => store.open(&bytes)?,
        };
        Ok((Some(store), grants))
    }

    fn aad(&self) -> String {
        format!("{OAUTH_FILE}:{VERSION}:{}", self.key_id)
    }

    fn open(&self, bytes: &[u8]) -> Result<Vec<StoredGrant>, String> {
        let damaged = || format!("{OAUTH_FILE}: damaged");
        let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| damaged())?;
        // This field is unauthenticated until the tag verifies. Never echo
        // arbitrary file content in the startup diagnostic.
        let id = &envelope.key_id;
        if envelope.version != VERSION
            || id.len() != 16
            || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(damaged());
        }
        if *id != self.key_id {
            return Err(format!(
                "{OAUTH_FILE}: written under another seal_key (key id {id}): load that key, or remove {OAUTH_FILE} and connect each app again"
            ));
        }
        let mut plaintext = Zeroizing::new(
            STANDARD
                .decode(envelope.ciphertext)
                .map_err(|_| damaged())?,
        );
        self.cipher
            .decrypt_in_place(
                (&envelope.nonce).into(),
                self.aad().as_bytes(),
                &mut *plaintext,
            )
            .map_err(|_| damaged())?;
        serde_json::from_slice(&plaintext).map_err(|_| damaged())
    }

    pub(super) fn save(&self, grants: &[StoredGrant]) -> Result<(), String> {
        if grants.is_empty() {
            return safe_file::unlink_in_dir(&self.dir, OAUTH_FILE)
                .map_err(|e| format!("{OAUTH_FILE}: {e}"));
        }
        let failed = || format!("{OAUTH_FILE}: cannot encrypt grants");
        let mut nonce = [0; 12];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| failed())?;
        // Include room for JSON escaping and the tag so the plaintext buffer
        // never moves. Only authenticated ciphertext reaches the temp file.
        let mut bytes = Zeroizing::new(Vec::with_capacity(grants.len() * 24 * 1024));
        serde_json::to_writer(&mut *bytes, grants).map_err(|_| failed())?;
        self.cipher
            .encrypt_in_place((&nonce).into(), self.aad().as_bytes(), &mut *bytes)
            .map_err(|_| failed())?;
        let file = serde_json::to_vec(&Envelope {
            version: VERSION,
            key_id: self.key_id.clone(),
            nonce,
            ciphertext: STANDARD.encode(&*bytes),
        })
        .map_err(|_| failed())?;
        if file.len() as u64 > MAX_FILE {
            return Err(format!("{OAUTH_FILE}: too large"));
        }
        safe_file::write_in_dir(&self.dir, OAUTH_FILE, &file)
            .map_err(|e| format!("{OAUTH_FILE}: {e}"))
    }
}
