//! Only a public OpenSSH user certificate is returned. Neither the CA nor
//! the subject is selected by the request. No extensions grant forwarding.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ssh_key::{
    Algorithm, PrivateKey, PublicKey,
    certificate::{Builder, CertType},
};

use super::*;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub(super) key: Key,
    public_key: String,
    principals: Vec<String>,
    ttl_secs: u64,
}

impl Certificate {
    fn subject(&self) -> Result<PublicKey> {
        let public = PublicKey::from_openssh(&self.public_key).map_err(|_| ())?;
        let bytes = public.key_data().ed25519().ok_or(())?;
        if ed25519_dalek::VerifyingKey::from_bytes(&bytes.0)
            .map_err(|_| ())?
            .is_weak()
            || !public.comment().is_empty()
            || public.to_openssh().map_err(|_| ())? != self.public_key
        {
            return Err(());
        }
        Ok(public)
    }

    pub(super) fn valid(&self) -> bool {
        (1..=3600).contains(&self.ttl_secs)
            && (1..=16).contains(&self.principals.len())
            && self
                .principals
                .iter()
                .all(|name| crate::secrets::valid_name(name))
            && self.subject().is_ok()
    }

    pub(super) fn private_key(&self, key: &str) -> Result<PrivateKey> {
        let binary = Zeroizing::new(STANDARD.decode(key).map_err(|_| ())?);
        let ca = PrivateKey::from_bytes(&binary).map_err(|_| ())?;
        if ca.is_encrypted()
            || ca.algorithm() != Algorithm::Ed25519
            || ca.public_key().key_data() == self.subject()?.key_data()
        {
            return Err(());
        }
        Ok(ca)
    }

    pub(super) fn issue(&self, key: &str) -> Result<Issued> {
        let ca = self.private_key(key)?;
        let now = unix_now();
        let expires = now + self.ttl_secs;
        let mut builder = Builder::new_with_random_nonce(
            &mut rand::rngs::OsRng,
            self.subject()?.key_data().clone(),
            now,
            expires,
        )
        .map_err(|_| ())?;
        builder.cert_type(CertType::User).map_err(|_| ())?;
        builder.serial(rand::random()).map_err(|_| ())?;
        builder.key_id("boopie").map_err(|_| ())?;
        for principal in &self.principals {
            builder.valid_principal(principal).map_err(|_| ())?;
        }
        let cert = builder.sign(&ca).map_err(|_| ())?;
        let public = cert.to_openssh().map_err(|_| ())?;
        Ok(Issued::Certificate { public, expires })
    }
}
