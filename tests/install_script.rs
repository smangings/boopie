//! `install.sh` against a signed release served on loopback.
//!
//! The script needs `curl` and OpenSSL 3. Each test is skipped, with a note
//! on stderr, when either is missing, so `cargo test` still needs only Rust.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aac_broker::update::{self, MANIFEST, SIGNATURE};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn tools_present() -> Option<&'static str> {
    let target = update::this_target()?;
    let ok = |cmd: &str, arg: &str| {
        Command::new(cmd)
            .arg(arg)
            .output()
            .is_ok_and(|out| out.status.success())
    };
    if !ok("curl", "--version") {
        eprintln!("curl is not installed; skipping");
        return None;
    }
    let version = Command::new("openssl").arg("version").output().ok()?;
    if !String::from_utf8_lossy(&version.stdout).starts_with("OpenSSL 3") {
        eprintln!("OpenSSL 3 is not installed; skipping");
        return None;
    }
    Some(target)
}

fn temp_dir(name: &str) -> PathBuf {
    let mut random = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut random);
    let dir = std::env::temp_dir()
        .join("aac-broker-tests")
        .join(format!("install-{name}-{}", hex::encode(random)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    dir
}

fn signing_key() -> SigningKey {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    SigningKey::from_bytes(&bytes)
}

fn write_public_key(dir: &Path, key: &SigningKey) -> PathBuf {
    let mut der = SPKI_PREFIX.to_vec();
    der.extend_from_slice(key.verifying_key().as_bytes());
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    );
    let path = dir.join("release.pem");
    std::fs::write(&path, pem).expect("write key");
    path
}

fn fake_binary(binary: &str, version: &str) -> Vec<u8> {
    format!("#!/bin/sh\necho '{binary} {version}'\n").into_bytes()
}

/// The files of a signed release, by URL path.
fn release(key: &SigningKey, version: &str, target: &str) -> HashMap<String, Vec<u8>> {
    let mut manifest = String::new();
    let mut files = HashMap::new();
    for binary in update::BINARIES {
        let name = format!("{binary}-v{version}-{target}");
        let body = fake_binary(binary, version);
        manifest.push_str(&format!("{}  {name}\n", hex::encode(Sha256::digest(&body))));
        files.insert(format!("/releases/download/v{version}/{name}"), body);
    }
    let signature = key.sign(manifest.as_bytes()).to_bytes().to_vec();
    for dir in [
        "/releases/latest/download".to_string(),
        format!("/releases/download/v{version}"),
    ] {
        files.insert(format!("{dir}/{MANIFEST}"), manifest.clone().into_bytes());
        files.insert(format!("{dir}/{SIGNATURE}"), signature.clone());
    }
    files
}

/// Serve `files` on loopback; anything else is a 404. Returns the base URL.
fn serve(files: HashMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!(
        "http://127.0.0.1:{}/releases",
        listener.local_addr().expect("addr").port()
    );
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
            let path = request.split(' ').nth(1).unwrap_or("");
            let reply = match files.get(path) {
                Some(location) if path.starts_with("/redirect/") => format!(
                    "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    String::from_utf8_lossy(location)
                ).into_bytes(),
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
    base
}

fn install(base: &str, home: &Path, env: &[(&str, &str)]) -> Output {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh");
    let mut cmd = Command::new("sh");
    cmd.arg(script)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("BOOPIE_RELEASE_URL", base);
    for (name, value) in env {
        cmd.env(name, value);
    }
    // Never let a test fall back to /usr/local/bin.
    if rustix::process::geteuid().is_root() && !env.iter().any(|(n, _)| *n == "BOOPIE_INSTALL_DIR")
    {
        cmd.env("BOOPIE_INSTALL_DIR", home.join("root-default"));
    }
    cmd.output().expect("run install.sh")
}

fn names(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn installs_both_binaries_from_a_signed_release() {
    let Some(target) = tools_present() else {
        return;
    };
    let dir = temp_dir("ok");
    let key = signing_key();
    let pem = write_public_key(&dir, &key);
    let base = serve(release(&key, "0.2.0", target));
    let bin = dir.join("bin");
    let out = install(
        &base,
        &dir,
        &[
            ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("utf-8")),
            ("BOOPIE_INSTALL_DIR", bin.to_str().expect("utf-8")),
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(
        names(&bin),
        vec!["aac-broker", "boopie"],
        "no temp files left"
    );
    for binary in update::BINARIES {
        let path = bin.join(binary);
        assert_eq!(
            std::fs::read(&path).expect("read"),
            fake_binary(binary, "0.2.0")
        );
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755);
        assert!(
            stdout.contains(&format!("installed {binary} 0.2.0 at ")),
            "{stdout}"
        );
    }

    // A pinned version, and only one binary.
    let one = dir.join("one");
    let out = install(
        &base,
        &dir,
        &[
            ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("utf-8")),
            ("BOOPIE_INSTALL_DIR", one.to_str().expect("utf-8")),
            ("BOOPIE_VERSION", "v0.2.0"),
            ("BOOPIE_BINARIES", "boopie"),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(names(&one), vec!["boopie"]);

    // Without BOOPIE_INSTALL_DIR a user other than root gets ~/.local/bin.
    // As root the default is /usr/local/bin, which a test must not touch.
    if !rustix::process::geteuid().is_root() {
        let out = install(
            &base,
            &dir,
            &[("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("utf-8"))],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(names(&dir.join(".local/bin")), vec!["aac-broker", "boopie"]);
    }
}

#[test]
fn the_key_embedded_in_the_script_is_used_by_default() {
    let Some(target) = tools_present() else {
        return;
    };
    let dir = temp_dir("embedded");
    let key = signing_key();
    let pem = std::fs::read_to_string(write_public_key(&dir, &key)).expect("pem");
    // What scripts/release-keygen writes into install.sh.
    let script = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh"))
        .expect("install.sh");
    let (head, rest) = script
        .split_once("\nrelease_key='\n")
        .expect("release_key block");
    let tail = rest
        .strip_prefix("'\n")
        .or_else(|| rest.split_once("\n'\n").map(|(_, tail)| tail))
        .expect("end of the block");
    let stamped = dir.join("install.sh");
    std::fs::write(&stamped, format!("{head}\nrelease_key='\n{pem}'\n{tail}")).expect("write");

    let base = serve(release(&key, "0.2.0", target));
    let bin = dir.join("bin");
    let out = Command::new("sh")
        .arg(&stamped)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &dir)
        .env("BOOPIE_RELEASE_URL", &base)
        .env("BOOPIE_INSTALL_DIR", &bin)
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(names(&bin), vec!["aac-broker", "boopie"]);

    // The same script refuses a release signed by another key.
    let base = serve(release(&signing_key(), "0.2.0", target));
    let out = Command::new("sh")
        .arg(&stamped)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &dir)
        .env("BOOPIE_RELEASE_URL", &base)
        .env("BOOPIE_INSTALL_DIR", dir.join("other"))
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("signature does not match"));
}

#[test]
fn without_a_key_it_refuses_to_install() {
    let Some(target) = tools_present() else {
        return;
    };
    let script = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh"))
        .expect("install.sh");
    if !script.contains("\nrelease_key='\n'\n") {
        return; // A key has been made; the test above covers the script.
    }
    let dir = temp_dir("no-key");
    let base = serve(release(&signing_key(), "0.2.0", target));
    let out = install(
        &base,
        &dir,
        &[(
            "BOOPIE_INSTALL_DIR",
            dir.join("bin").to_str().expect("utf-8"),
        )],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no release key yet"), "{stderr}");
    assert!(names(&dir.join("bin")).is_empty());
}

#[test]
fn a_wrong_key_installs_nothing() {
    let Some(target) = tools_present() else {
        return;
    };
    let dir = temp_dir("wrong-key");
    let pem = write_public_key(&dir, &signing_key());
    let base = serve(release(&signing_key(), "0.2.0", target));
    let bin = dir.join("bin");
    let out = install(
        &base,
        &dir,
        &[
            ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("utf-8")),
            ("BOOPIE_INSTALL_DIR", bin.to_str().expect("utf-8")),
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("signature does not match"), "{stderr}");
    assert!(names(&bin).is_empty(), "{:?}", names(&bin));
}

#[test]
fn a_tampered_binary_installs_nothing() {
    let Some(target) = tools_present() else {
        return;
    };
    let dir = temp_dir("tampered");
    let key = signing_key();
    let pem = write_public_key(&dir, &key);
    let mut files = release(&key, "0.2.0", target);
    files.insert(
        format!("/releases/download/v0.2.0/aac-broker-v0.2.0-{target}"),
        fake_binary("aac-broker", "6.6.6"),
    );
    let base = serve(files);
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    put_binary(&bin, "boopie", &fake_binary("boopie", "0.1.0"));
    let out = install(
        &base,
        &dir,
        &[
            ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("utf-8")),
            ("BOOPIE_INSTALL_DIR", bin.to_str().expect("utf-8")),
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("does not match SHA256SUMS"), "{stderr}");
    assert_eq!(names(&bin), vec!["boopie"]);
    assert_eq!(
        std::fs::read(bin.join("boopie")).expect("read"),
        fake_binary("boopie", "0.1.0")
    );
}

#[test]
fn another_release_served_under_a_pinned_version_is_refused() {
    let Some(target) = tools_present() else {
        return;
    };
    let dir = temp_dir("replay");
    let key = signing_key();
    let pem = write_public_key(&dir, &key);
    let replay = release(&key, "0.1.0", target)
        .into_iter()
        .map(|(path, body)| (path.replace("/v0.1.0/", "/v0.3.0/"), body))
        .collect();
    let base = serve(replay);
    let bin = dir.join("bin");
    let out = install(
        &base,
        &dir,
        &[
            ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("utf-8")),
            ("BOOPIE_INSTALL_DIR", bin.to_str().expect("utf-8")),
            ("BOOPIE_VERSION", "0.3.0"),
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("lists binaries for 0.1.0"), "{stderr}");
    assert!(names(&bin).is_empty());
}

#[test]
fn a_private_key_is_refused_and_not_printed() {
    let Some(target) = tools_present() else {
        return;
    };
    let dir = temp_dir("private");
    let key = signing_key();
    let body = "NOT-A-REAL-KEY-placeholder-for-the-private-key-body";
    let private = dir.join("private.pem");
    std::fs::write(
        &private,
        format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"),
    )
    .expect("write");
    let base = serve(release(&key, "0.2.0", target));
    let out = install(
        &base,
        &dir,
        &[
            ("BOOPIE_RELEASE_KEY_FILE", private.to_str().expect("utf-8")),
            (
                "BOOPIE_INSTALL_DIR",
                dir.join("bin").to_str().expect("utf-8"),
            ),
        ],
    );
    assert!(!out.status.success());
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(all.contains("private key"), "{all}");
    assert!(!all.contains(body), "{all}");
}

fn put_binary(dir: &Path, name: &str, body: &[u8]) {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write binary");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

#[test]
fn latest_checks_every_binary_but_a_pin_allows_downgrade() {
    let Some(target) = tools_present() else {
        return;
    };
    let home = temp_dir("downgrade");
    let bin = home.join("bin");
    std::fs::create_dir(&bin).expect("bin");
    let key = signing_key();
    let pem = write_public_key(&home, &key);
    let base = serve(release(&key, "0.2.0", target));
    let mut env = vec![
        ("BOOPIE_INSTALL_DIR", bin.to_str().expect("dir")),
        ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("pem")),
    ];
    put_binary(&bin, "boopie", &fake_binary("boopie", "0.1.0"));
    put_binary(&bin, "aac-broker", &fake_binary("aac-broker", "0.3.0"));
    let out = install(&base, &home, &env);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("BOOPIE_VERSION"));
    for (binary, version) in [("boopie", "0.1.0"), ("aac-broker", "0.3.0")] {
        assert_eq!(
            std::fs::read(bin.join(binary)).expect("read"),
            fake_binary(binary, version)
        );
    }
    env.push(("BOOPIE_VERSION", "0.2.0"));
    assert!(install(&base, &home, &env).status.success());
    env.pop();
    for binary in update::BINARIES {
        assert_eq!(
            std::fs::read(bin.join(binary)).expect("read"),
            fake_binary(binary, "0.2.0")
        );
    }
    let unchanged = b"#!/bin/sh\necho 'boopie 0.2.0'\n# local build\n";
    put_binary(&bin, "boopie", unchanged);
    let out = install(&base, &home, &env);
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("already installed")
    );
    assert_eq!(std::fs::read(bin.join("boopie")).expect("read"), unchanged);
    put_binary(
        &bin,
        "boopie",
        b"#!/bin/sh\necho 'boopie secret-output'\necho secret-output >&2\n",
    );
    let out = install(&base, &home, &env);
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("secret-output"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("secret-output"));
}

#[test]
fn installer_follows_semver_precedence_in_both_directions() {
    let Some(target) = tools_present() else {
        return;
    };
    let home = temp_dir("semver");
    let bin = home.join("bin");
    std::fs::create_dir(&bin).expect("bin");
    let key = signing_key();
    let pem = write_public_key(&home, &key);
    for (a, b) in [
        ("0.10.0", "0.9.0"),
        ("1.0.0", "1.0.0-rc.1"),
        ("1.0.0-rc.2", "1.0.0-rc.10"),
        ("1.0.0-alpha", "1.0.0-beta"),
        ("1.0.0-1", "1.0.0-alpha"),
        ("1.0.0-alpha", "1.0.0-alpha.1"),
        ("1.0.0-9007199254740992", "1.0.0-9007199254740993"),
    ] {
        for (old, new) in [(a, b), (b, a)] {
            put_binary(&bin, "boopie", &fake_binary("boopie", old));
            let out = install(
                &serve(release(&key, new, target)),
                &home,
                &[
                    ("BOOPIE_INSTALL_DIR", bin.to_str().expect("dir")),
                    ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("pem")),
                    ("BOOPIE_BINARIES", "boopie"),
                ],
            );
            let newer = semver::Version::parse(new).expect("new")
                > semver::Version::parse(old).expect("old");
            assert_eq!(
                out.status.success(),
                newer,
                "{old} -> {new}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                std::fs::read(bin.join("boopie")).expect("read"),
                fake_binary("boopie", if newer { new } else { old })
            );
        }
    }
}

#[test]
fn refuses_directory_targets_and_rolls_back_failed_second_rename() {
    let Some(target) = tools_present() else {
        return;
    };
    let home = temp_dir("rollback");
    let bin = home.join("bin");
    std::fs::create_dir_all(bin.join("aac-broker")).expect("directory target");
    let key = signing_key();
    let pem = write_public_key(&home, &key);
    let base = serve(release(&key, "0.2.0", target));
    let path = format!(
        "{}:{}",
        home.display(),
        std::env::var("PATH").expect("path")
    );
    let env = [
        ("BOOPIE_INSTALL_DIR", bin.to_str().expect("dir")),
        ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("pem")),
        ("PATH", path.as_str()),
    ];
    let old = fake_binary("boopie", "0.1.0");
    put_binary(&bin, "boopie", &old);
    let out = install(&base, &home, &env);
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("not a regular file")
    );
    assert_eq!(std::fs::read(bin.join("boopie")).expect("read"), old);
    std::fs::remove_dir(bin.join("aac-broker")).expect("empty directory");
    put_binary(&bin, "aac-broker", &fake_binary("aac-broker", "0.1.0"));
    put_binary(
        &home,
        "mv",
        b"#!/bin/sh\ncase $4 in */aac-broker) exit 1;; esac\nexec /bin/mv \"$@\"\n",
    );
    for existing in [true, false] {
        if !existing {
            std::fs::remove_file(bin.join("boopie")).expect("remove");
        }
        let out = install(&base, &home, &env);
        assert!(
            !out.status.success()
                && String::from_utf8_lossy(&out.stderr).contains("rolled back boopie")
        );
        assert!(out.stdout.is_empty());
        if existing {
            assert_eq!(std::fs::read(bin.join("boopie")).expect("read"), old);
            assert_eq!(names(&bin), ["aac-broker", "boopie"]);
        } else {
            assert_eq!(names(&bin), ["aac-broker"]);
        }
    }
}

#[test]
fn loopback_mirror_cannot_redirect_to_plain_http() {
    let Some(_) = tools_present() else { return };
    let home = temp_dir("redirect");
    let pem = write_public_key(&home, &signing_key());
    let base = serve(HashMap::from([(
        "/redirect/latest/download/SHA256SUMS".into(),
        b"http://192.0.2.1/private-url".to_vec(),
    )]))
    .replace("/releases", "/redirect");
    // Catch any attempt to follow the redirect locally instead of leaving the host.
    let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy");
    proxy.set_nonblocking(true).expect("nonblocking");
    let url = format!("http://{}", proxy.local_addr().expect("addr"));
    let out = install(
        &base,
        &home,
        &[
            ("BOOPIE_RELEASE_KEY_FILE", pem.to_str().expect("pem")),
            ("http_proxy", &url),
            ("no_proxy", "127.0.0.1"),
        ],
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot download SHA256SUMS") && !err.contains("private-url"));
    assert_eq!(
        proxy.accept().expect_err("no connection").kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn plain_http_to_another_host_is_refused() {
    let Some(_) = tools_present() else { return };
    let dir = temp_dir("http");
    let out = install(
        "http://mirror.example.com/releases",
        &dir,
        &[("BOOPIE_RELEASE_KEY_FILE", "/nonexistent")],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("must be https://"), "{stderr}");
}
