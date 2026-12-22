//! The proxy's installation key never enters the upstream HTTP client. Only
//! CONNECT's authenticated, configured DNS name may reach `leaf`.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use time::OffsetDateTime;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
use tokio_rustls::rustls::{ServerConfig, crypto, sign::CertifiedKey};
use zeroize::Zeroizing;

use crate::safe_file::{ReadFile, read_in_dir, write_in_dir};

const KEY: &str = "proxy-ca.key";
const CERT: &str = "proxy-ca.pem";
const INVALID: &str = "invalid or inconsistent proxy CA files";
const CACHE_LIMIT: usize = 64;
const CACHE_TIME: Duration = Duration::from_secs(12 * 3600);

pub(crate) struct Authority {
    issuer: Issuer<'static, KeyPair>,
    leaves: Mutex<VecDeque<Leaf>>,
}

struct Leaf {
    name: String,
    created: Instant,
    config: Arc<ServerConfig>,
}

impl Authority {
    /// The console holds the exclusive state lock. Each file is published
    /// atomically; a partial installation is never silently replaced.
    pub(crate) fn open(dir: &OwnedFd) -> Result<Self, String> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "boopie proxy CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let cert = read_in_dir(dir, CERT, 4096)?;
        let key = match (read_in_dir(dir, KEY, 4096)?, cert) {
            (ReadFile::Missing, ReadFile::Missing) => {
                let key = KeyPair::generate().map_err(|_| "cannot generate proxy CA key")?;
                let now = OffsetDateTime::now_utc();
                params.not_before = now - time::Duration::minutes(5);
                params.not_after = now + time::Duration::days(3650);
                let cert = params
                    .self_signed(&key)
                    .map_err(|_| "cannot create proxy CA")?;
                write_in_dir(dir, KEY, key.serialized_der())?;
                write_in_dir(dir, CERT, cert.pem().as_bytes())?;
                key
            }
            (ReadFile::Bytes(key), ReadFile::Bytes(cert)) => {
                let key = Zeroizing::new(key);
                let cert = CertificateDer::from_pem_slice(&cert).map_err(|_| INVALID)?;
                let private = PrivatePkcs8KeyDer::from(key.to_vec());
                CertifiedKey::from_der(
                    vec![cert],
                    private.into(),
                    &crypto::aws_lc_rs::default_provider(),
                )
                .and_then(|pair| pair.keys_match())
                .map_err(|_| INVALID)?;
                KeyPair::try_from(key.as_slice()).map_err(|_| INVALID)?
            }
            _ => return Err(INVALID.into()),
        };
        Ok(Self {
            issuer: Issuer::new(params, key),
            leaves: Mutex::default(),
        })
    }

    pub(super) fn leaf(&self, name: &str) -> Result<Arc<ServerConfig>, &'static str> {
        let mut leaves = super::super::lock(&self.leaves);
        leaves.retain(|leaf| leaf.created.elapsed() < CACHE_TIME);
        if let Some(leaf) = leaves.iter().find(|leaf| leaf.name == name) {
            return Ok(Arc::clone(&leaf.config));
        }
        let failed = "cannot issue service certificate";
        let key = KeyPair::generate().map_err(|_| failed)?;
        let mut params = CertificateParams::new(vec![name.to_owned()]).map_err(|_| failed)?;
        params
            .distinguished_name
            .push(DnType::CommonName, "boopie proxy service");
        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(1);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        // Strict RFC 5280 clients, such as Python 3.13+, reject a leaf without it.
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer).map_err(|_| failed)?;
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| failed)?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.into()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .map_err(|_| failed)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        if leaves.len() == CACHE_LIMIT {
            leaves.pop_front();
        }
        leaves.push_back(Leaf {
            name: name.to_owned(),
            created: Instant::now(),
            config: Arc::clone(&config),
        });
        Ok(config)
    }
}
