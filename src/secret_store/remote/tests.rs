use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TOKEN: &str = "remote-token-sentinel";
const VALUE: &str = "remote-value-sentinel";

fn kv() -> Target {
    Target::Kv {
        mount: "kv".into(),
        path: "apps/build".into(),
    }
}

// The production constructor accepts HTTPS only. Here the HTTP transport
// is private to the fixture, with the same request builder and response path.
async fn fixture(target: Target, status: u16, body: &str) -> (Result<Secret, String>, String) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let origin =
        Url::parse(&format!("http://{}", listener.local_addr().expect("addr"))).expect("url");
    let timeout = if status == 0 {
        Duration::from_millis(200)
    } else {
        Duration::from_secs(3)
    };
    let store = Remote {
        origin,
        client: client(false, timeout).expect("client"),
        target,
        token: Zeroizing::new(TOKEN.into()),
    };
    let server = async {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = vec![0; 4096];
        let mut end = 0;
        while !request[..end].ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut request[end..]).await.expect("request");
            assert_ne!(n, 0);
            end += n;
        }
        if status == 0 {
            // No response. A deadline must close the connection.
            assert_eq!(stream.read(&mut [0]).await.expect("close"), 0);
        } else {
            let reply = format!(
                "HTTP/1.1 {status} Test\r\nLocation: /redirect\r\nConnection: close\r\n\r\n{body}"
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
        String::from_utf8_lossy(&request[..end]).into_owned()
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(store.fetch("KEY"), server)
    })
    .await
    .expect("bounded read")
}

#[tokio::test]
async fn requests_and_replies_are_bound_to_exact_targets() {
    let connect = || Target::Connect {
        vault: "vault".into(),
        fields: HashMap::from([(
            "KEY".into(),
            Field {
                item: "item".into(),
                field: "field".into(),
            },
        )]),
    };
    let body = r#"{"vault":{"id":"vault"},"id":"item","fields":[{"id":"other","label":"field","value":"ignored"},{"id":"field","value":"remote-value-sentinel"}]}"#;
    let (value, request) = fixture(connect(), 200, body).await;
    assert_eq!(value.expect("field").as_str(), VALUE);
    assert!(request.starts_with("GET /v1/vaults/vault/items/item HTTP/1.1\r\n"));
    assert!(request.contains(&format!("authorization: Bearer {TOKEN}\r\n")));
    for malformed in [
        body.replace("other", "field"),
        body.replace("item", "different"),
        body.replace("\"id\":\"vault\"", "\"id\":\"wrong\""),
        body.replace("\"id\":\"field\"", "\"id\":\"not-field\""),
    ] {
        assert!(connect().extract(malformed.as_bytes(), "KEY").is_err());
    }
    let shared = || Target::Shared {
        project: "project".into(),
        environment: "dev".into(),
        folder: "/apps/build".into(),
    };
    let body = r#"{"secret":{"type":"shared","workspace":"project","environment":"dev","secretPath":"/apps/build","secretKey":"KEY","secretValue":"remote-value-sentinel","secretValueHidden":false}}"#;
    let (value, request) = fixture(shared(), 200, body).await;
    assert_eq!(value.expect("shared").as_str(), VALUE);
    assert!(request.starts_with("GET /api/v4/secrets/KEY?projectId=project&environment=dev&secretPath=%2Fapps%2Fbuild&type=shared&includeImports=false&expandSecretReferences=false HTTP/1.1\r\n"));
    assert!(request.contains(&format!("authorization: Bearer {TOKEN}\r\n")));
    for wrong in ["project", "dev", "/apps/build", "KEY", "shared", "false"] {
        assert!(
            shared()
                .extract(body.replace(wrong, "true").as_bytes(), "KEY")
                .is_err()
        );
    }
    let (value, request) = fixture(
        kv(),
        200,
        r#"{"data":{"data":{"other":"ignored","KEY":"remote-value-sentinel"}}}"#,
    )
    .await;
    assert_eq!(value.expect("kv").as_str(), VALUE);
    assert!(request.starts_with("GET /v1/kv/data/apps/build HTTP/1.1\r\n"));
    assert!(request.contains(&format!("x-vault-token: {TOKEN}\r\n")));
    assert!(!request.contains("authorization:"));
}

#[tokio::test]
async fn provider_failures_are_bounded_and_opaque() {
    let echo = format!("{TOKEN} {VALUE}");
    let large = "x".repeat(MAX_OUTPUT + 1);
    for (status, body) in [
        (0, ""),
        (302, echo.as_str()),
        (403, &echo),
        (500, &echo),
        (200, &echo),
        (200, &large),
        (200, r#"{"data":{"data":{"KEY":"remote-token-sentinel"}}}"#),
        (200, r#"{"data":{"data":{"KEY":"a","K\u0045Y":"b"}}}"#),
        (
            200,
            r#"{"data":{"data":{"KEY":"a"}},"data":{"data":{"KEY":"b"}}}"#,
        ),
        (200, r#"{"data":{"data":{"KEY":1}}}"#),
        (200, r#"{"data":{"data":{"KEY":""}}}"#),
        (200, r#"{"data":{"data":{"KEY":"bad\u0000key"}}}"#),
        (200, r#"{"data":{"data":{"key":"other"}}}"#),
    ] {
        let (result, _) = fixture(kv(), status, body).await;
        assert_eq!(result.expect_err("must refuse"), UNAVAILABLE);
    }
}
