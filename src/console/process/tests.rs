use super::*;
use crate::console::{OpenOpts, TrustConfig};
use crate::process_peer::fail_once;
use crate::session_client::RunScope;
use crate::testutil::{temp_dir, write_private};

fn fixture() -> (Arc<Console>, Zeroizing<String>) {
    let config = TrustConfig::parse(
        br#"{"vaults":[{"name":"lab","services":[{
        "name":"up","host":"api.example.com","scheme":"https","permission":"never",
        "credential":{"header":"authorization","value_file":"up.token"}
    }]}]}"#,
    )
    .expect("config");
    let creds = temp_dir("creds");
    write_private(&creds.join("up.token"), b"credential-canary");
    let console = Console::open(
        config,
        &temp_dir("state"),
        &creds,
        OpenOpts::new("https://example.com", "proxy"),
    )
    .expect("console");
    let key = console
        .create_machine("operator", "job", "lab".into(), vec!["up".into()], 1, 1)
        .expect("machine");
    (console, key)
}

async fn issue(control: &mut UnixStream, key: &str) -> String {
    let mut hello = [0; HELLO.len()];
    control.read_exact(&mut hello).await.expect("hello");
    assert_eq!(hello, HELLO);
    let request = Zeroizing::new(
        serde_json::to_vec(&Run {
            key,
            scope: RunScope::Services(vec!["up".into()]),
        })
        .expect("request"),
    );
    control.write_u16(request.len() as u16).await.expect("size");
    control.write_all(&request).await.expect("request");
    assert_eq!(control.read_u8().await.expect("issued"), 1);
    let mut name = [0; 32];
    control.read_exact(&mut name).await.expect("name");
    String::from_utf8(name.to_vec()).expect("socket")
}

#[tokio::test]
async fn control_accept_failure_still_allows_issuance() {
    let (console, key) = fixture();
    let path = temp_dir("ctrl").join("run");
    let issuer = ProcessIssuer::bind(&path).expect("bind");
    let client = async {
        let mut control = UnixStream::connect(path).await.expect("connect");
        issue(&mut control, &key).await;
        assert_eq!(console.sessions().0.len(), 1);
        control.shutdown().await.expect("close");
        assert_eq!(control.read_u8().await.expect("end"), 1);
        assert!(console.sessions().1[0].stopped);
    };
    tokio::select! {
        _ = issuer.serve_with(console.clone(), fail_once()) => panic!("issuer stopped"),
        result = timeout(TIMEOUT, client) => result.expect("bounded issuance"),
    }
}

#[tokio::test]
async fn data_accept_failure_keeps_the_same_session() {
    let (console, key) = fixture();
    let dir = temp_dir("data");
    let (mut control, server) = UnixStream::pair().expect("control");
    let run = control_run(
        console.clone(),
        server,
        dir.clone(),
        Arc::default(),
        fail_once(),
    );
    let client = async {
        let path = dir.join(issue(&mut control, &key).await);
        let id = console.sessions().0[0].id.clone();
        let mut stream = UnixStream::connect(&path).await.expect("data socket");
        stream
            .write_all(
                b"GET http://api.example.com/items HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
            )
            .await
            .expect("call");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("reply");
        assert!(response.starts_with("HTTP/1.1 403 ") && response.contains("permission is never"));
        assert!(console.session(&id).expect("same session").open);
        control.shutdown().await.expect("close");
        assert_eq!(control.read_u8().await.expect("end"), 1);
        assert!(!path.exists() && console.session(&id).expect("ended").stopped);
    };
    timeout(TIMEOUT, async { tokio::join!(run, client) })
        .await
        .expect("bounded run");
}

#[tokio::test]
async fn control_loss_interrupts_repeated_data_accept_backoff() {
    let (console, key) = fixture();
    let dir = temp_dir("eof");
    let (mut control, server) = UnixStream::pair().expect("control");
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let run = control_run(
        console.clone(),
        server,
        dir.clone(),
        Arc::default(),
        async |_| {
            tx.try_send(tokio::time::Instant::now()).expect("attempt");
            Err(io::ErrorKind::ConnectionAborted.into())
        },
    );
    let client = async {
        let path = dir.join(issue(&mut control, &key).await);
        let first = rx.recv().await.expect("first");
        tokio::time::pause();
        let second = rx.recv().await.expect("second");
        assert!(second - first >= Duration::from_millis(50));
        drop(control);
        // Keep virtual time still while the runtime observes EOF. The lease
        // must end without waiting for the next 50 ms retry.
        for _ in 0..100 {
            if !path.exists() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(tokio::time::Instant::now(), second);
        assert!(!path.exists() && console.sessions().1[0].stopped);
        assert!(rx.try_recv().is_err());
    };
    timeout(TIMEOUT, async { tokio::join!(run, client) })
        .await
        .expect("bounded cleanup");
}
