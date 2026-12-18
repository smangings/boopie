use super::*;
use crate::testutil::{seal_file, temp_dir, write_private};
use std::os::unix::fs::{PermissionsExt, symlink};

const SYSTEMD: &str = r#"{"type":"systemd","credentials":{"KEY":"store-value-demo"}}"#;
const TOKEN: &str = "private-token-marker";

fn config(dir: &Path, text: &str) -> Result<Config, String> {
    let file = dir.join("readers.json");
    write_private(&file, text.as_bytes());
    Config::load(&file)
}

#[test]
fn documented_registry_binds_without_fetching_any_values() {
    let dir = temp_dir("store-example");
    let readers = include_str!("../../docs/reference/readers.md");
    let example = readers
        .split_once("## Choosing secret-store readers")
        .expect("reader docs")
        .1
        .split_once("```json\n")
        .expect("example")
        .1
        .split_once("```")
        .expect("example end")
        .0;
    let registry = config(&dir, example).expect("documented registry");
    for suffix in ["default", "build", "publish", "shared"] {
        write_private(&dir.join(format!("store-token-{suffix}")), TOKEN.as_bytes());
    }
    write_private(&dir.join("store-age-reader"), b"AGE-SECRET-KEY-1MARKER");
    let bound = registry.bind(&dir).expect("readers");
    assert_eq!(bound.named.len(), 5);
    assert!(bound.default.is_some());
}

#[test]
fn strict_private_registry_never_quotes_bad_input() {
    let dir = temp_dir("store-config");
    let many = (0..MAX_SCOPES)
        .map(|i| format!(r#""s{i}":{SYSTEMD}"#))
        .collect::<Vec<_>>()
        .join(",");
    let registry = format!(r#"{{"named":{{{many}}}}}"#);
    let stores = config(&dir, &registry)
        .and_then(|c| c.bind(&dir))
        .expect("64 scopes");
    assert_eq!(stores.named.len(), MAX_SCOPES);
    assert!(stores.resolve(None).is_err());
    assert!(stores.resolve(Some("S0")).is_err());
    assert!(
        config(&dir, &registry)
            .and_then(|c| c.default_reader(&dir))
            .is_err()
    );
    for bad in [
        "{}",
        "[]",
        r#"{"default":null}"#,
        r#"{"default":{"type":"bws","project":"example","token_file":"store-token-key","server_url":null}}"#,
        &format!(r#"{{"named":{{{many},"extra":{SYSTEMD}}}}}"#),
        &format!(r#"{{"named":{{"bad alias":{SYSTEMD}}}}}"#),
        &format!(r#"{{"default":{SYSTEMD},"default":{SYSTEMD}}}"#),
        &format!(r#"{{"named":{{"a":{SYSTEMD},"\u0061":{SYSTEMD}}}}}"#),
        &format!(r#"{{"default":{SYSTEMD},"token":"{TOKEN}"}}"#),
        &format!(
            r#"{{"default":{{"type":"systemd","token":"{TOKEN}","credentials":{{"KEY":"store-value-k"}}}}}}"#
        ),
        r#"{"default":{"type":"systemd","credentials":{"KEY":"store-value-a","KEY":"store-value-b"}}}"#,
        r#"{"default":{"type":"systemd","credentials":{"KEY":"seal_key"}}}"#,
        r#"{"default":{"type":"systemd","credentials":{"KEY":"store-token-auth"}}}"#,
        r#"{"default":{"type":"systemd","credentials":{"KEY":"store-value-../psks.json"}}}"#,
        r#"{"default":{"type":"systemd","credentials":{"1KEY":"store-value-a"}}}"#,
        r#"{"default":{"type":"sops","file":"relative","age_key_file":"store-age-a"}}"#,
        r#"{"default":{"type":"other"}}"#,
    ] {
        let err = config(&dir, bad)
            .and_then(|c| c.bind(&dir))
            .err()
            .expect("invalid config");
        assert_eq!(err, INVALID);
    }
    let path = dir.join("readers.json");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(Config::load(&path).is_err());
    symlink(&path, dir.join("link")).expect("link");
    assert!(Config::load(&dir.join("link")).is_err());
}

#[tokio::test]
async fn only_the_console_default_is_loaded_and_values_are_not_cached() {
    let dir = temp_dir("store-default");
    let text = format!(
        r#"{{"default":{SYSTEMD},"named":{{"other":{{"type":"kv_v2","origin":"https://example.com","token_file":"store-token-demo","mount":"kv","path":"apps/build"}}}}}}"#
    );
    let reader = config(&dir, &text)
        .and_then(|c| c.default_reader(&dir))
        .expect("default without broker token");
    assert!(config(&dir, &text).and_then(|c| c.bind(&dir)).is_err());
    let file = dir.join("store-value-demo");
    for value in ["first", "π\n", &"a".repeat(4096)] {
        write_private(&file, value.as_bytes());
        assert_eq!(reader.fetch("KEY").await.expect("fetch").as_str(), value);
    }
    for value in [b"".as_slice(), &[0xff], b"bad\0value", &[b'a'; 4097]] {
        write_private(&file, value);
        assert_eq!(
            reader.fetch("KEY").await.expect_err("invalid value"),
            UNAVAILABLE
        );
    }
    assert!(!reader.supports("MISSING"));
    assert!(reader.fetch("../seal_key").await.is_err());
    let key = crate::sealed::SealKey::generate();
    seal_file(&dir, &key, "store-value-demo", b"sealed");
    assert!(reader.fetch("KEY").await.is_err());
    std::fs::remove_file(&file).expect("remove plain");
    assert_eq!(
        reader.fetch("KEY").await.expect("opened").as_str(),
        "sealed"
    );
    seal_file(&dir, &key, "store-token-demo", TOKEN.as_bytes());
    assert!(config(&dir, &text).and_then(|c| c.bind(&dir)).is_ok());
    write_private(&dir.join("store-token-demo"), TOKEN.as_bytes());
    assert!(config(&dir, &text).and_then(|c| c.bind(&dir)).is_err());
}

#[test]
fn remote_settings_are_fixed_and_private() {
    let dir = temp_dir("store-remote");
    let file = dir.join("store-token-demo");
    write_private(&file, TOKEN.as_bytes());
    for target in [
        r#""type":"connect","vault":"vault","fields":{"KEY":{"item":"item","field":"password"}}"#,
        r#""type":"kv_v2","mount":"kv","path":"apps/build""#,
        r#""type":"infisical","project":"project","environment":"test","folder":"/build""#,
    ] {
        let text = format!(
            r#"{{"default":{{{target},"token_file":"store-token-demo","origin":"https://example.com"}}}}"#
        );
        let bind = |text: &str| config(&dir, text).and_then(|c| c.default_reader(&dir));
        let reader = bind(&text).expect("reader");
        assert!(reader.supports("KEY"));
        assert!(!reader.supports("bad/name"));
        for bad in [
            "http://example.com",
            "https://user@example.com",
            "https://example.com/..",
            "https://example.com?x",
            "https://example.com#key",
            "https://example.com:0",
        ] {
            assert!(bind(&text.replace("https://example.com", bad)).is_err());
        }
        let bad = text.replace("build", "..").replace("password", "../other");
        assert!(bind(&bad).is_err());
        assert!(bind(&text.replace("store-token-demo", "identity")).is_err());
    }
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).expect("permissions");
    assert!(token(&dir, "store-token-demo").is_err());
    symlink(file, dir.join("store-token-link")).expect("link");
    assert!(token(&dir, "store-token-link").is_err());
}
