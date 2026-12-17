//! Holds the listener's connection to the relay and feeds its requests to
//! the broker. Restarts the SDK client if it stops, with backoff.

use std::sync::Arc;
use std::time::Duration;

use ap_client::{
    FingerprintVerificationReply, ProxyClient, UserClient, UserClientHandle,
    UserClientNotification, UserClientRequest,
};
use ap_proxy_protocol::IdentityKeyPair;

use crate::broker::{Broker, Hook};
use crate::secrets::NamedPsk;
use crate::stores::{FileIdentity, FilePskStore, NoResumeStore};
use crate::util::{clean_text, scrub_hex_runs, unix_now};

pub type ProxyFactory = Box<dyn Fn() -> Box<dyn ProxyClient> + Send + Sync>;

pub async fn run(
    broker: Arc<Broker>,
    identity: IdentityKeyPair,
    psks: Vec<NamedPsk>,
    proxy: ProxyFactory,
) {
    let mut backoff = Duration::from_secs(2);
    loop {
        if !broker.new_session() {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }
        // Also retire a disconnected listener's outstanding approvals during
        // connect or backoff, not just while actively consuming requests.
        let monitor = async {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if !broker.relay_current() {
                    break;
                }
            }
        };
        let listen = async {
            let connected = UserClient::connect(
                Box::new(FileIdentity::new(identity.clone())),
                Box::new(NoResumeStore),
                proxy(),
                Some(Box::new(Hook::new(&broker))),
                Some(Box::new(FilePskStore::new(&psks, unix_now()))),
            )
            .await;
            match connected {
                Ok(handle) => {
                    backoff = Duration::from_secs(2);
                    broker.set_relay_up(true);
                    drive(&broker, handle).await;
                    broker.set_relay_up(false);
                    eprintln!("listener stopped; starting again");
                }
                Err(e) => {
                    broker.set_relay_up(false);
                    eprintln!(
                        "relay connect failed: {}",
                        clean_text(&scrub_hex_runs(&e.to_string()), 200)
                    );
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(120));
        };
        tokio::select! {
            _ = listen => {},
            _ = monitor => broker.set_relay_up(false),
        }
    }
}

async fn drive(broker: &Arc<Broker>, handle: UserClientHandle) {
    let UserClientHandle {
        client,
        mut notifications,
        mut requests,
    } = handle;
    loop {
        tokio::select! {
            n = notifications.recv() => match n {
                Some(n) => on_notification(broker, n),
                None => break,
            },
            r = requests.recv() => match r {
                Some(UserClientRequest::CredentialRequest { query, identity, reply }) => {
                    // Returns without waiting on a secret-store fetch. That
                    // work runs on the runtime, under a small concurrency cap.
                    broker.on_request(query, identity, reply);
                }
                Some(UserClientRequest::VerifyFingerprint { reply, .. }) => {
                    // Only PSK pairings are accepted.
                    let _ = reply.send(FingerprintVerificationReply { approved: false, name: None });
                }
                None => break,
            },
        }
    }
    drop(client);
}

fn on_notification(broker: &Broker, n: UserClientNotification) {
    match n {
        UserClientNotification::Listening {} | UserClientNotification::Reconnected {} => {
            broker.set_relay_up(true)
        }
        UserClientNotification::ClientDisconnected {} => broker.set_relay_up(false),
        UserClientNotification::Reconnecting { attempt } => {
            broker.set_relay_up(false);
            eprintln!("relay reconnecting, attempt {attempt}");
        }
        UserClientNotification::Error { message, context } => {
            // Decryption and parsing errors can quote a request; keep only the kind.
            let message = if message.starts_with("Serialization error") {
                "serialization error".to_owned()
            } else {
                clean_text(&scrub_hex_runs(&message), 160)
            };
            eprintln!(
                "listener error ({}): {message}",
                context.as_deref().unwrap_or("-")
            );
        }
        _ => {}
    }
}
