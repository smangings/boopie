use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};

use super::*;

const TARGET: &str = "x86_64-unknown-linux-gnu";

fn signing_key() -> SigningKey {
    let bytes: [u8; 32] = hex::decode(crate::util::random_hex(32))
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    SigningKey::from_bytes(&bytes)
}

fn pem(key: &VerifyingKey) -> String {
    let mut der = SPKI_PREFIX.to_vec();
    der.extend_from_slice(key.as_bytes());
    format!(
        "{PEM_BEGIN}\n{}\n{PEM_END}\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A fake binary: a shell script that answers `--version` like the real one.
fn fake_binary(binary: &str, version: &str) -> Vec<u8> {
    format!("#!/bin/sh\necho '{binary} {version}'\n").into_bytes()
}

fn manifest_for(files: &[(&str, &[u8])]) -> String {
    files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", sha256_hex(bytes)))
        .collect()
}

/// A release server on loopback. Every path it serves is in `files`; any
/// other path is a 404. It records the paths it was asked for.
struct Server {
    base: String,
    asked: Arc<Mutex<Vec<String>>>,
}

fn serve(files: HashMap<String, Vec<u8>>) -> Server {
    serve_with_redirect(files, None)
}

fn serve_with_redirect(files: HashMap<String, Vec<u8>>, redirect: Option<String>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!(
        "http://127.0.0.1:{}/releases",
        listener.local_addr().expect("addr").port()
    );
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request = String::new();
            if reader.read_line(&mut request).is_err() {
                continue;
            }
            loop {
                let mut header = String::new();
                match reader.read_line(&mut header) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if header == "\r\n" => break,
                    Ok(_) => {}
                }
            }
            let path = request.split(' ').nth(1).unwrap_or("").to_owned();
            log.lock().expect("log").push(path.clone());
            if path == "/releases/latest/download/SHA256SUMS"
                && let Some(location) = &redirect
            {
                let _ = write!(
                    stream,
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                continue;
            }
            let reply = match files.get(&path) {
                Some(body) => {
                    let mut reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    reply.extend_from_slice(body);
                    reply
                }
                None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            };
            let _ = stream.write_all(&reply);
        }
    });
    Server { base, asked }
}

/// A signed release of `version` for [`TARGET`], laid out as a release base
/// serves it: under `latest/download/` and `download/v<version>/`.
struct Release {
    key: SigningKey,
    files: HashMap<String, Vec<u8>>,
}

fn release(version: &str) -> Release {
    let key = signing_key();
    let boopie = fake_binary("boopie", version);
    let broker = fake_binary("aac-broker", version);
    let boopie_name = format!("boopie-v{version}-{TARGET}");
    let broker_name = format!("aac-broker-v{version}-{TARGET}");
    let manifest = manifest_for(&[(&boopie_name, &boopie), (&broker_name, &broker)]);
    let signature = key.sign(manifest.as_bytes()).to_bytes().to_vec();
    let mut files = HashMap::new();
    for dir in [
        "/releases/latest/download".to_string(),
        format!("/releases/download/v{version}"),
    ] {
        files.insert(format!("{dir}/{MANIFEST}"), manifest.clone().into_bytes());
        files.insert(format!("{dir}/{SIGNATURE}"), signature.clone());
    }
    let dir = format!("/releases/download/v{version}");
    files.insert(format!("{dir}/{boopie_name}"), boopie);
    files.insert(format!("{dir}/{broker_name}"), broker);
    Release { key, files }
}

/// An install directory holding an old `boopie` and `aac-broker`.
fn install_dir(name: &str) -> PathBuf {
    let dir = crate::testutil::temp_dir(name);
    for binary in BINARIES {
        let path = dir.join(binary);
        std::fs::write(&path, fake_binary(binary, "0.1.0")).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    dir
}

fn opts(base: &str) -> Options {
    Options {
        from: Some(base.to_owned()),
        ..Options::default()
    }
}

fn v(text: &str) -> Version {
    Version::parse(text).expect("version")
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn arguments_parse() {
    let words = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(parse_args(&[]).expect("none"), Options::default());
    let parsed = parse_args(&words(&[
        "--check",
        "--version",
        "v0.2.0",
        "--key=/etc/boopie/release.pem",
        "--from",
        "https://mirror.example.com/boopie/releases/",
    ]))
    .expect("all");
    assert!(parsed.check);
    assert_eq!(parsed.version, Some(v("0.2.0")));
    assert_eq!(parsed.key, Some(PathBuf::from("/etc/boopie/release.pem")));
    assert_eq!(
        parsed.from.as_deref(),
        Some("https://mirror.example.com/boopie/releases/")
    );
    assert_eq!(
        parse_args(&words(&["--version=1.0.0-rc.1"]))
            .expect("pre-release")
            .version,
        Some(v("1.0.0-rc.1"))
    );
    for bad in [
        words(&["--check", "--check"]),
        words(&["--version"]),
        words(&["--version", "latest"]),
        words(&["--version", "1.0.0+build"]),
        words(&["--version", "1.0.0", "--version", "1.0.1"]),
        words(&["--key="]),
        words(&["--from"]),
        words(&["--force"]),
        words(&["now"]),
        words(&["--check=yes"]),
    ] {
        assert!(parse_args(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_public_key_is_one_ed25519_pem_block() {
    let key = signing_key().verifying_key();
    let text = format!("A comment above the key.\n\n{}", pem(&key));
    assert_eq!(parse_public_key(&text).expect("parse"), Some(key));
    assert_eq!(parse_public_key("no key here\n").expect("none"), None);

    let twice = format!("{}{}", pem(&key), pem(&key));
    assert!(parse_public_key(&twice).is_err());
    let unterminated = format!("{PEM_BEGIN}\nMCowBQYDK2VwAyEA\n");
    assert!(parse_public_key(&unterminated).is_err());
    assert!(parse_public_key(&format!("{PEM_BEGIN}\n!!!\n{PEM_END}\n")).is_err());
    // An RSA or P-256 key is not accepted, only Ed25519.
    let mut wrong = SPKI_PREFIX.to_vec();
    wrong[8] = 0x71;
    wrong.extend_from_slice(key.as_bytes());
    let wrong = format!(
        "{PEM_BEGIN}\n{}\n{PEM_END}\n",
        base64::engine::general_purpose::STANDARD.encode(wrong)
    );
    assert!(parse_public_key(&wrong).is_err());
}

#[test]
fn a_private_key_is_refused_without_echoing_it() {
    let secret = "NOT-A-REAL-KEY-placeholder-for-the-private-key-body";
    let text = format!("-----BEGIN PRIVATE KEY-----\n{secret}\n-----END PRIVATE KEY-----\n");
    let err = parse_public_key(&text).expect_err("private");
    assert!(err.contains("private key"), "{err}");
    assert!(!err.contains(secret), "{err}");

    let dir = crate::testutil::temp_dir("private-key");
    let path = dir.join("release.pem");
    std::fs::write(&path, &text).expect("write");
    let failure = release_key(Some(&path)).expect_err("private");
    assert_eq!(failure.code, exit::USAGE);
    assert!(!failure.message.contains(secret), "{}", failure.message);
}

#[test]
fn the_built_in_key_and_the_install_script_agree() {
    let built_in = parse_public_key(RELEASE_KEY_PEM).expect("release/public-key.pem");
    let script = include_str!("../../install.sh");
    let block = script
        .split_once("\nrelease_key='")
        .and_then(|(_, rest)| rest.split_once('\''))
        .map(|(block, _)| block)
        .expect("install.sh has a release_key='...' block");
    let embedded = parse_public_key(block).expect("install.sh key block");
    assert_eq!(
        built_in, embedded,
        "install.sh and release/public-key.pem hold different keys; run scripts/release-keygen"
    );
    if built_in.is_none() {
        let failure = release_key(None).expect_err("no key yet");
        assert_eq!(failure.code, exit::USAGE);
        assert!(failure.message.contains("--key"), "{}", failure.message);
    }
}

#[test]
fn the_signature_covers_every_byte_of_the_manifest() {
    let key = signing_key();
    let manifest = b"0000000000000000000000000000000000000000000000000000000000000000  boopie-v0.2.0-x86_64-unknown-linux-gnu\n";
    let signature = key.sign(manifest).to_bytes();
    verify(&key.verifying_key(), manifest, &signature).expect("good");

    let mut tampered = manifest.to_vec();
    tampered[0] = b'1';
    assert!(verify(&key.verifying_key(), &tampered, &signature).is_err());
    let other = signing_key().verifying_key();
    assert!(verify(&other, manifest, &signature).is_err());
    assert!(verify(&key.verifying_key(), manifest, &signature[..63]).is_err());
    assert!(verify(&key.verifying_key(), manifest, &[0u8; 64]).is_err());
}

#[test]
fn a_signature_made_with_openssl_verifies() {
    // The release workflow and install.sh use the openssl CLI. Skipped when
    // it is not installed, so the tests still need only Rust.
    let dir = crate::testutil::temp_dir("openssl");
    let private = dir.join("key.pem");
    let public = dir.join("pub.pem");
    let manifest = dir.join(MANIFEST);
    let signature = dir.join(SIGNATURE);
    let openssl = |args: &[&str]| {
        std::process::Command::new("openssl")
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
    };
    match openssl(&["version"]) {
        Ok(status) if status.success() => {}
        _ => {
            eprintln!("openssl is not installed; skipping");
            return;
        }
    }
    let body = fake_binary("boopie", "0.2.0");
    std::fs::write(
        &manifest,
        manifest_for(&[(&format!("boopie-v0.2.0-{TARGET}"), &body)]),
    )
    .expect("write");
    let path = |p: &Path| p.to_str().expect("utf-8").to_owned();
    for args in [
        vec!["genpkey", "-algorithm", "ed25519", "-out", &path(&private)],
        vec![
            "pkey",
            "-in",
            &path(&private),
            "-pubout",
            "-out",
            &path(&public),
        ],
        vec![
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            &path(&private),
            "-in",
            &path(&manifest),
            "-out",
            &path(&signature),
        ],
    ] {
        let status = openssl(&args).expect("openssl");
        if !status.success() {
            eprintln!("this openssl has no Ed25519 pkeyutl -rawin (OpenSSL 3 does); skipping");
            return;
        }
    }
    let key = release_key(Some(&public)).expect("openssl public key");
    let bytes = std::fs::read(&manifest).expect("manifest");
    verify(&key, &bytes, &std::fs::read(&signature).expect("sig")).expect("verifies");
    let parsed = parse_manifest(&bytes).expect("parse");
    assert_eq!(parsed.version, v("0.2.0"));
}

#[test]
fn the_manifest_names_one_version_and_plain_files() {
    let a = sha256_hex(b"a");
    let b = sha256_hex(b"b");
    let text = format!(
        "{a}  boopie-v0.3.0-rc.1-{TARGET}\n{b} *aac-broker-v0.3.0-rc.1-aarch64-unknown-linux-gnu\n{a}  notes.txt\n{b}  boopie-v0.3.0-rc.1-{TARGET}.tar.gz\n"
    );
    let parsed = parse_manifest(text.as_bytes()).expect("parse");
    assert_eq!(parsed.version, v("0.3.0-rc.1"));
    assert_eq!(parsed.entries.len(), 2);
    let entry = parsed.entry("boopie", TARGET).expect("boopie");
    assert_eq!(entry.file, format!("boopie-v0.3.0-rc.1-{TARGET}"));
    assert_eq!(hex::encode(entry.sha256), a);
    assert!(
        parsed
            .entry("aac-broker", "aarch64-unknown-linux-gnu")
            .is_some()
    );
    assert!(parsed.entry("aac-broker", TARGET).is_none());

    for bad in [
        format!("{a}  boopie-v0.2.0-{TARGET}\n{b}  aac-broker-v0.2.1-{TARGET}\n"),
        format!("{a}  boopie-v0.2.0-{TARGET}\n{b}  boopie-v0.2.0-{TARGET}\n"),
        format!("{a}  ../boopie-v0.2.0-{TARGET}\n"),
        format!("{a}  bin/boopie-v0.2.0-{TARGET}\n"),
        format!("{a}  .boopie-v0.2.0-{TARGET}\n"),
        format!("{a} boopie-v0.2.0-{TARGET}\n"),
        format!("{}  boopie-v0.2.0-{TARGET}\n", &a[..63]),
        format!("{a}  boopie-vlatest-{TARGET}\n"),
        format!("{a}  boopie-0.2.0-{TARGET}\n"),
        format!("{a}  boopie-v0.2.0-{TARGET}.tar.gz\n"),
        format!("{a}  boopie-v0.2.0+build-{TARGET}\n"),
        format!("{a}  notes.txt\n"),
        String::new(),
    ] {
        assert!(parse_manifest(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(parse_manifest(&[0xff, 0xfe]).is_err());
}

#[test]
fn only_a_newer_release_is_installed_unless_one_is_pinned() {
    let installed = v("0.2.0");
    assert_eq!(
        decide(&installed, None, &v("0.3.0")).expect("newer"),
        Decision::Install
    );
    assert_eq!(
        decide(&installed, None, &v("0.2.0")).expect("same"),
        Decision::UpToDate
    );
    assert_eq!(
        decide(&installed, None, &v("0.1.9")).expect("older"),
        Decision::LatestIsOlder
    );
    assert_eq!(
        decide(&installed, None, &v("0.3.0-rc.1")).expect("pre"),
        Decision::Install
    );
    assert_eq!(
        decide(&installed, Some(&v("0.1.0")), &v("0.1.0")).expect("pinned older"),
        Decision::Install
    );
    // A pinned release whose manifest is for another version is a replay of
    // some other release's signed files.
    assert!(decide(&installed, Some(&v("0.3.0")), &v("0.1.0")).is_err());
}

#[test]
fn only_https_or_loopback_http_is_allowed() {
    let ok = |url: &str| allowed_url(&reqwest::Url::parse(url).expect("url"));
    assert!(ok("https://github.com/example/boopie/releases"));
    assert!(ok("http://127.0.0.1:8080/releases"));
    assert!(ok("http://[::1]:8080/releases"));
    assert!(ok("http://localhost/releases"));
    assert!(!ok("http://mirror.example.com/releases"));
    assert!(!ok("http://10.0.0.1/releases"));
    assert!(!ok("ftp://mirror.example.com/releases"));
    assert!(!ok("file:///srv/releases"));

    for bad in [
        "mirror.example.com/releases",
        "http://mirror.example.com/releases",
        "https://user:hunter2@mirror.example.com/releases",
        "https://mirror.example.com/releases?token=x",
    ] {
        let failure = Releases::new(bad).err().expect(bad);
        assert_eq!(failure.code, exit::USAGE, "{bad}");
        assert!(!failure.message.contains("hunter2"), "{}", failure.message);
    }
    let releases = Releases::new("https://mirror.example.com/releases/").expect("ok");
    assert_eq!(
        releases.url(None, MANIFEST),
        "https://mirror.example.com/releases/latest/download/SHA256SUMS"
    );
    assert_eq!(
        releases.url(Some(&v("0.2.0")), "boopie-v0.2.0-x"),
        "https://mirror.example.com/releases/download/v0.2.0/boopie-v0.2.0-x"
    );
}

#[tokio::test]
async fn plaintext_redirects_cannot_change_origin_or_downgrade_tls() {
    let local = reqwest::Url::parse("http://127.0.0.1/releases").expect("local");
    let https = reqwest::Url::parse("https://127.0.0.1/releases").expect("https");
    assert!(!allowed_redirect(&https, &local));
    assert!(allowed_redirect(&local, &https));
    let other = serve(HashMap::new());
    for location in [
        "http://192.0.2.1/private-url".to_owned(),
        format!("{}/private-url", other.base),
    ] {
        let server = serve_with_redirect(HashMap::new(), Some(location));
        let releases = Releases::new(&server.base).expect("client");
        let err = releases
            .fetch(None, MANIFEST, MAX_MANIFEST)
            .await
            .expect_err("unsafe redirect");
        assert!(
            err.contains("redirect was refused") && !err.contains("private-url"),
            "{err}"
        );
    }
    assert!(other.asked.lock().expect("log").is_empty());
    let server = serve_with_redirect(
        HashMap::from([("/same".into(), b"ok".to_vec())]),
        Some("/same".into()),
    );
    let releases = Releases::new(&server.base).expect("client");
    assert_eq!(
        releases
            .fetch(None, MANIFEST, MAX_MANIFEST)
            .await
            .expect("same origin"),
        b"ok"
    );
}

fn prepare_replacements(dir: &Path) -> Vec<Replacement> {
    installed_binaries(&dir.join("boopie"))
        .expect("installed")
        .into_iter()
        .rev()
        .map(|found| {
            let new = stage(&found, b"new").expect("stage");
            Replacement::prepare((found, new)).expect("backup")
        })
        .collect()
}

#[test]
fn failed_second_rename_rolls_back_and_cleans_up() {
    let dir = install_dir("rollback");
    let mut files = prepare_replacements(&dir);
    let blocked = dir.join("blocked");
    std::fs::create_dir(&blocked).expect("mkdir");
    std::fs::write(blocked.join("entry"), b"occupied").expect("write");
    files[1].found.path = blocked;
    let failure = commit(&mut files, &v("0.2.0")).expect_err("rename over directory");
    assert!(failure.message.contains("rolled back aac-broker"));
    drop(files);
    for binary in BINARIES {
        assert_eq!(
            std::fs::read(dir.join(binary)).expect("read"),
            fake_binary(binary, "0.1.0")
        );
    }
    assert_eq!(dir_names(&dir), ["aac-broker", "blocked", "boopie"]);
}

#[test]
fn a_failed_backup_leaves_both_binaries_untouched() {
    let dir = install_dir("backup");
    let mut found = installed_binaries(&dir.join("boopie")).expect("installed");
    let first = found.pop().expect("broker");
    let new = stage(&first, b"new").expect("stage");
    let backup = Replacement::prepare((first, new)).expect("first");
    let mut second = found.pop().expect("boopie");
    let new = stage(&second, b"new").expect("stage");
    second.path = dir.join("missing");
    let failure = Replacement::prepare((second, new))
        .err()
        .expect("no original");
    assert!(failure.message.contains("nothing was replaced"));
    drop(backup);
    assert_eq!(dir_names(&dir), ["aac-broker", "boopie"]);
    for binary in BINARIES {
        assert_eq!(
            std::fs::read(dir.join(binary)).expect("read"),
            fake_binary(binary, "0.1.0")
        );
    }
}

#[test]
fn this_target_is_a_published_one() {
    if (cfg!(all(target_os = "linux", target_env = "gnu")) || cfg!(target_os = "macos"))
        && matches!(std::env::consts::ARCH, "x86_64" | "aarch64")
    {
        let target = this_target().expect("target");
        assert!(TARGETS.contains(&target));
    }
}

#[tokio::test]
async fn updates_both_binaries_from_a_signed_release() {
    let rel = release("0.2.0");
    let server = serve(rel.files.clone());
    let dir = install_dir("update");
    let exe = dir.join("boopie");
    std::fs::set_permissions(
        dir.join("aac-broker"),
        std::fs::Permissions::from_mode(0o750),
    )
    .expect("chmod");

    let report = run(
        &opts(&server.base),
        &rel.key.verifying_key(),
        &exe,
        &v("0.1.0"),
        TARGET,
    )
    .await
    .expect("update");
    assert_eq!(report.replaced.len(), 2, "{report:?}");
    for binary in BINARIES {
        let path = dir.join(binary);
        assert_eq!(
            std::fs::read(&path).expect("read"),
            fake_binary(binary, "0.2.0")
        );
        assert!(
            report
                .lines
                .iter()
                .any(|l| l.starts_with(&format!("installed {binary} 0.2.0 at "))),
            "{report:?}"
        );
    }
    let mode = |name: &str| {
        std::fs::metadata(dir.join(name))
            .expect("meta")
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(mode("boopie"), 0o755);
    assert_eq!(mode("aac-broker"), 0o750, "the old mode is kept");
    assert_eq!(
        dir_names(&dir),
        vec!["aac-broker", "boopie"],
        "no temp files left"
    );
    let asked = server.asked.lock().expect("asked").clone();
    assert!(asked.contains(&"/releases/latest/download/SHA256SUMS".to_string()));
    assert!(asked.contains(&format!("/releases/download/v0.2.0/boopie-v0.2.0-{TARGET}")));

    // Run again: the same version is up to date and nothing is downloaded.
    let again = run(
        &opts(&server.base),
        &rel.key.verifying_key(),
        &exe,
        &v("0.2.0"),
        TARGET,
    )
    .await
    .expect("again");
    assert!(again.replaced.is_empty());
    assert_eq!(again.lines, vec!["boopie 0.2.0 is up to date".to_string()]);
}

#[tokio::test]
async fn check_reports_and_replaces_nothing() {
    let rel = release("0.2.0");
    let server = serve(rel.files.clone());
    let dir = install_dir("check");
    let mut o = opts(&server.base);
    o.check = true;
    let report = run(
        &o,
        &rel.key.verifying_key(),
        &dir.join("boopie"),
        &v("0.1.0"),
        TARGET,
    )
    .await
    .expect("check");
    assert!(report.replaced.is_empty());
    assert_eq!(
        report.lines,
        vec!["boopie 0.2.0 is available (installed: 0.1.0)".to_string()]
    );
    assert_eq!(
        std::fs::read(dir.join("boopie")).expect("read"),
        fake_binary("boopie", "0.1.0")
    );
    let asked = server.asked.lock().expect("asked").clone();
    assert!(
        asked
            .iter()
            .all(|p| p.ends_with(MANIFEST) || p.ends_with(SIGNATURE)),
        "{asked:?}"
    );
}

#[tokio::test]
async fn a_bad_signature_stops_before_any_binary_is_downloaded() {
    let rel = release("0.2.0");
    let server = serve(rel.files.clone());
    let dir = install_dir("bad-sig");
    let other = signing_key().verifying_key();
    let failure = run(
        &opts(&server.base),
        &other,
        &dir.join("boopie"),
        &v("0.1.0"),
        TARGET,
    )
    .await
    .expect_err("wrong key");
    assert_eq!(failure.code, exit::ERROR);
    assert!(failure.message.contains("signature"), "{}", failure.message);
    let asked = server.asked.lock().expect("asked").clone();
    assert!(
        !asked.iter().any(|p| p.contains(TARGET)),
        "downloaded a binary before the signature checked out: {asked:?}"
    );
    assert_eq!(
        std::fs::read(dir.join("boopie")).expect("read"),
        fake_binary("boopie", "0.1.0")
    );
}

#[tokio::test]
async fn a_binary_that_does_not_match_the_manifest_replaces_nothing() {
    let mut rel = release("0.2.0");
    let broker = format!("/releases/download/v0.2.0/aac-broker-v0.2.0-{TARGET}");
    rel.files.insert(broker, fake_binary("aac-broker", "6.6.6"));
    let server = serve(rel.files.clone());
    let dir = install_dir("tampered");
    let failure = run(
        &opts(&server.base),
        &rel.key.verifying_key(),
        &dir.join("boopie"),
        &v("0.1.0"),
        TARGET,
    )
    .await
    .expect_err("tampered");
    assert!(
        failure.message.contains("does not match"),
        "{}",
        failure.message
    );
    for binary in BINARIES {
        assert_eq!(
            std::fs::read(dir.join(binary)).expect("read"),
            fake_binary(binary, "0.1.0"),
            "{binary} was replaced"
        );
    }
    assert_eq!(
        dir_names(&dir),
        vec!["aac-broker", "boopie"],
        "no temp files left"
    );
}

#[tokio::test]
async fn a_binary_that_reports_another_version_replaces_nothing() {
    // Signed and matching the manifest, but not the release it claims to be.
    let key = signing_key();
    let boopie = fake_binary("boopie", "0.1.5");
    let name = format!("boopie-v0.2.0-{TARGET}");
    let manifest = manifest_for(&[(&name, &boopie)]);
    let mut files = HashMap::new();
    files.insert(
        format!("/releases/latest/download/{MANIFEST}"),
        manifest.clone().into_bytes(),
    );
    files.insert(
        format!("/releases/latest/download/{SIGNATURE}"),
        key.sign(manifest.as_bytes()).to_bytes().to_vec(),
    );
    files.insert(format!("/releases/download/v0.2.0/{name}"), boopie);
    let server = serve(files);
    let dir = crate::testutil::temp_dir("wrong-version");
    let exe = dir.join("boopie");
    std::fs::write(&exe, fake_binary("boopie", "0.1.0")).expect("write");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let failure = run(
        &opts(&server.base),
        &key.verifying_key(),
        &exe,
        &v("0.1.0"),
        TARGET,
    )
    .await
    .expect_err("wrong version");
    assert!(
        failure.message.contains("does not report"),
        "{}",
        failure.message
    );
    assert_eq!(
        std::fs::read(&exe).expect("read"),
        fake_binary("boopie", "0.1.0")
    );
    assert_eq!(dir_names(&dir), vec!["boopie"]);
}

#[tokio::test]
async fn a_pinned_version_may_be_older_and_must_match_its_manifest() {
    let rel = release("0.1.0");
    let server = serve(rel.files.clone());
    let dir = install_dir("pinned");
    let mut o = opts(&server.base);
    o.version = Some(v("0.1.0"));
    let report = run(
        &o,
        &rel.key.verifying_key(),
        &dir.join("boopie"),
        &v("0.2.0"),
        TARGET,
    )
    .await
    .expect("downgrade");
    assert_eq!(report.replaced.len(), 2);
    let asked = server.asked.lock().expect("asked").clone();
    assert!(asked.contains(&"/releases/download/v0.1.0/SHA256SUMS".to_string()));
    assert!(!asked.iter().any(|p| p.contains("/latest/")), "{asked:?}");

    // The 0.1.0 files served as release 0.3.0 are refused.
    let mut replay = HashMap::new();
    for (path, body) in &rel.files {
        replay.insert(path.replace("/v0.1.0/", "/v0.3.0/"), body.clone());
    }
    let server = serve(replay);
    o = opts(&server.base);
    o.version = Some(v("0.3.0"));
    let failure = run(
        &o,
        &rel.key.verifying_key(),
        &dir.join("boopie"),
        &v("0.2.0"),
        TARGET,
    )
    .await
    .expect_err("replay");
    assert!(
        failure.message.contains("lists binaries for 0.1.0"),
        "{}",
        failure.message
    );
}

#[tokio::test]
async fn the_latest_being_older_changes_nothing() {
    let rel = release("0.1.0");
    let server = serve(rel.files.clone());
    let dir = install_dir("older");
    let report = run(
        &opts(&server.base),
        &rel.key.verifying_key(),
        &dir.join("boopie"),
        &v("0.2.0-rc.1"),
        TARGET,
    )
    .await
    .expect("older");
    assert!(report.replaced.is_empty());
    assert!(report.lines[0].contains("nothing changed"), "{report:?}");
}

#[tokio::test]
async fn only_boopie_is_replaced_when_aac_broker_is_not_beside_it() {
    let rel = release("0.2.0");
    let server = serve(rel.files.clone());
    let dir = crate::testutil::temp_dir("alone");
    let exe = dir.join("boopie");
    std::fs::write(&exe, fake_binary("boopie", "0.1.0")).expect("write");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let report = run(
        &opts(&server.base),
        &rel.key.verifying_key(),
        &exe,
        &v("0.1.0"),
        TARGET,
    )
    .await
    .expect("update");
    assert_eq!(
        report.replaced,
        vec![std::fs::canonicalize(&exe).expect("path")]
    );
    assert_eq!(dir_names(&dir), vec!["boopie"]);
}

#[tokio::test]
async fn a_release_without_this_target_replaces_nothing() {
    let rel = release("0.2.0");
    let server = serve(rel.files.clone());
    let dir = install_dir("no-target");
    let failure = run(
        &opts(&server.base),
        &rel.key.verifying_key(),
        &dir.join("boopie"),
        &v("0.1.0"),
        "aarch64-unknown-linux-gnu",
    )
    .await
    .expect_err("no target");
    assert!(failure.message.contains("has no"), "{}", failure.message);
    assert_eq!(
        std::fs::read(dir.join("boopie")).expect("read"),
        fake_binary("boopie", "0.1.0")
    );
}

#[tokio::test]
async fn no_release_published_is_a_clear_error() {
    let server = serve(HashMap::new());
    let dir = install_dir("none");
    let failure = run(
        &opts(&server.base),
        &signing_key().verifying_key(),
        &dir.join("boopie"),
        &v("0.1.0"),
        TARGET,
    )
    .await
    .expect_err("none");
    assert_eq!(failure.code, exit::ERROR);
    assert!(
        failure.message.contains("is a release published"),
        "{}",
        failure.message
    );
}
