//! The storage traits `ap-client` needs, backed by the credential files.

use ap_client::{
    ClientError, ConnectionInfo, ConnectionStore, ConnectionUpdate, IdentityFingerprint,
    IdentityProvider, PskEntry, PskId, PskStore,
};
use ap_proxy_protocol::IdentityKeyPair;
use async_trait::async_trait;

use crate::secrets::NamedPsk;

/// The broker's identity, read from the `identity` credential.
pub struct FileIdentity(IdentityKeyPair);

impl FileIdentity {
    pub fn new(keypair: IdentityKeyPair) -> Self {
        Self(keypair)
    }
}

#[async_trait]
impl IdentityProvider for FileIdentity {
    async fn identity(&self) -> IdentityKeyPair {
        self.0.clone()
    }
}

/// Reusable PSKs from `psks.json`. Read-only: the page never mints a PSK and
/// the SDK cannot add or drop one.
pub struct FilePskStore {
    entries: Vec<PskEntry>,
}

impl FilePskStore {
    pub fn new(psks: &[NamedPsk], created_at: u64) -> Self {
        let entries = psks
            .iter()
            .map(|p| PskEntry {
                psk_id: p.psk.id(),
                psk: p.psk.clone(),
                name: Some(p.name.clone()),
                created_at,
            })
            .collect();
        Self { entries }
    }
}

fn read_only() -> ClientError {
    ClientError::InvalidState {
        expected: "a writable PSK store".to_string(),
        current: "psks.json is read-only".to_string(),
    }
}

#[async_trait]
impl PskStore for FilePskStore {
    async fn get(&self, psk_id: &PskId) -> Option<PskEntry> {
        self.entries.iter().find(|e| &e.psk_id == psk_id).cloned()
    }

    async fn save(&mut self, _entry: PskEntry) -> Result<(), ClientError> {
        Err(read_only())
    }

    async fn remove(&mut self, _psk_id: &PskId) -> Result<(), ClientError> {
        Err(read_only())
    }

    async fn list(&self) -> Vec<PskEntry> {
        self.entries.clone()
    }
}

/// A connection store that never hands back a cached session.
///
/// With the SDK's normal store, a requester the listener has seen before may
/// re-handshake with no PSK at all, and the only thing naming it is the
/// sender fingerprint the relay reports. Reporting every handshake as new makes
/// the SDK require a PSK from `psks.json` each time, so a relay can't pose as a
/// paired requester. Session keys therefore never reach disk either; pairings
/// the page lists are kept by the broker itself, without keys.
pub struct NoResumeStore;

#[async_trait]
impl ConnectionStore for NoResumeStore {
    async fn get(&self, _fingerprint: &IdentityFingerprint) -> Option<ConnectionInfo> {
        None
    }

    async fn save(&mut self, _connection: ConnectionInfo) -> Result<(), ClientError> {
        Ok(())
    }

    async fn update(&mut self, _update: ConnectionUpdate) -> Result<(), ClientError> {
        Ok(())
    }

    async fn list(&self) -> Vec<ConnectionInfo> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ap_client::Psk;

    #[tokio::test]
    async fn external_psk_import_uses_sdk_ids_and_is_read_only() {
        // A PSK made outside the broker, as the pairing script does.
        let psk = Psk::generate();
        let json = format!(r#"{{"alpha": "{}"}}"#, psk.to_hex());
        let psks = crate::secrets::parse_psks(json.as_bytes()).expect("parses");
        let mut store = FilePskStore::new(&psks, 7);

        let listed = store.list().await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].psk_id, psk.id());
        assert_eq!(listed[0].name.as_deref(), Some("alpha"));
        assert!(listed[0].psk == psk);

        let got = store.get(&psk.id()).await.expect("found by Psk::id()");
        assert!(got.psk == psk);
        assert!(store.get(&Psk::generate().id()).await.is_none());

        let entry = listed[0].clone();
        assert!(store.save(entry).await.is_err());
        assert!(store.remove(&psk.id()).await.is_err());
        assert_eq!(store.list().await.len(), 1);
    }

    #[tokio::test]
    async fn no_resume_store_never_returns_a_session() {
        let mut store = NoResumeStore;
        let fp = IdentityFingerprint([1; 32]);
        store
            .save(ConnectionInfo {
                fingerprint: fp,
                name: Some("mac".into()),
                cached_at: 1,
                last_connected_at: 1,
                transport_state: None,
            })
            .await
            .expect("save is accepted");
        assert!(store.get(&fp).await.is_none());
        assert!(store.list().await.is_empty());
    }
}
