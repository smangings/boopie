use super::*;
use crate::testutil::{temp_dir, write_private};
use std::os::unix::fs::PermissionsExt;

fn script(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("decrypt");
    let stub = format!(
        r#"#!/bin/sh
set -eu
test "$*" = 'decrypt --input-type json --output-type json'
test "$SOPS_AGE_KEY" = 'AGE-SECRET-KEY-1MARKER'
test -z "${{HOME+x}}${{CREDENTIALS_DIRECTORY+x}}${{BWS_ACCESS_TOKEN+x}}"
/bin/cat >/dev/null
echo "$SOPS_AGE_KEY secret-value-marker" >&2
{body}
"#
    );
    write_private(&path, stub.as_bytes());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    path
}

#[tokio::test]
async fn decrypts_only_an_unambiguous_private_map_and_discards_diagnostics() {
    let dir = temp_dir("encrypted-store");
    let file = dir.join("secrets.json");
    let key = Zeroizing::new("AGE-SECRET-KEY-1MARKER".to_string());
    write_private(&dir.join("store-age-demo"), key.as_bytes());
    assert!(encrypted(&dir, file.clone(), "store-age-demo".into()).is_ok());
    let key_path = dir.join("store-age-demo");
    write_private(&key_path, b"# generated\nAGE-SECRET-KEY-PQ-1MARKER\n");
    assert!(encrypted(&dir, file.clone(), "store-age-demo".into()).is_ok());
    write_private(&key_path, b"AGE-PLUGIN-TEST-1MARKER");
    assert!(encrypted(&dir, file.clone(), "store-age-demo".into()).is_err());
    let store = Encrypted {
        file: file.clone(),
        key,
    };
    let input = r#"{"KEY":"ENC[fixture]","sops":{"age":[],"mac":"encrypted"}}"#;
    let bin = script(&dir, r#"echo '{"KEY":"secret-value-marker"}'"#);
    for invalid in [
        input.replace("ENC[fixture]", "plain"),
        input.replace("age", "kms"),
        input.replace("\"KEY\":", "\"KEY\":\"ENC[other]\",\"KEY\":"),
        input.replace("KEY", "key"),
    ] {
        write_private(&file, invalid.as_bytes());
        assert!(store.read("KEY", &bin, TIMEOUT).await.is_err());
    }
    write_private(&file, input.as_bytes());
    assert_eq!(
        store
            .read("KEY", &bin, TIMEOUT)
            .await
            .expect("decrypt")
            .as_str(),
        "secret-value-marker"
    );
    for fail in [
        r#"echo '{"KEY":"secret-value-marker"}'; exit 1"#,
        r#"echo '{"KEY":"secret-value-marker","KEY":"other"}'"#,
        r#"echo '{"KEY":false}'"#,
        r#"echo "$SOPS_AGE_KEY secret-value-marker""#,
        "exec /usr/bin/head -c 1048577 /dev/zero",
    ] {
        let bin = script(&dir, fail);
        assert!(store.read("KEY", &bin, TIMEOUT).await.is_err());
    }
    let bin = script(&dir, "exec /bin/sleep 10");
    let start = tokio::time::Instant::now();
    assert!(
        store
            .read("KEY", &bin, Duration::from_millis(100))
            .await
            .is_err()
    );
    assert!(start.elapsed() < Duration::from_secs(3));
}
