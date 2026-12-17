use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use super::*;
use crate::testutil::{temp_dir, write_private};

// Built at test time; not a real credential.
fn canary() -> String {
    format!("sealed-canary-{}", crate::util::random_hex(12))
}

/// A key in `dir`, and `name` sealed there for it.
fn seal_into(dir: &Path, name: &str, value: &str) -> SealKey {
    let key = SealKey::generate();
    crate::testutil::seal_file(dir, &key, name, value.as_bytes());
    key
}

fn private_hex(key: &SealKey) -> String {
    key.encode()
        .strip_prefix(KEY_PREFIX)
        .expect("prefix")
        .to_owned()
}

#[test]
fn a_sealed_value_opens_only_as_its_name_with_its_key() {
    let key = SealKey::generate();
    let value = canary();
    let text = seal(&key.public(), "ntfy_token", value.as_bytes()).expect("seal");
    assert!(text.starts_with(SEALED_PREFIX), "{text}");
    assert!(
        text.ends_with('\n') && text.matches('\n').count() == 1,
        "{text}"
    );
    assert!(!text.contains(&value), "the sealed text holds the value");
    assert!(
        !text.contains(&STANDARD.encode(&value)),
        "the value is only encoded"
    );
    assert!(text.contains(&key.public().key_id()), "{text}");

    let opened = open(&key, "ntfy_token", text.as_bytes(), "ntfy_token.sealed").expect("open");
    assert_eq!(opened.as_slice(), value.as_bytes());

    // Two seals of one value differ: each has its own ephemeral key.
    let again = seal(&key.public(), "ntfy_token", value.as_bytes()).expect("seal");
    assert_ne!(text, again);

    let other = SealKey::generate();
    let renamed =
        open(&key, "bws_token", text.as_bytes(), "bws_token.sealed").expect_err("renamed");
    let wrong_key =
        open(&other, "ntfy_token", text.as_bytes(), "ntfy_token.sealed").expect_err("key");
    assert!(renamed.contains("does not open"), "{renamed}");
    assert!(wrong_key.contains(&key.public().key_id()), "{wrong_key}");
    assert!(wrong_key.contains(&other.public().key_id()), "{wrong_key}");

    // Flip one byte of the ciphertext.
    let (head, body) = text.trim_end().rsplit_once(':').expect("body");
    let mut raw = STANDARD.decode(body).expect("base64");
    let last = raw.len() - 1;
    raw[last] ^= 1;
    let tampered = format!("{head}:{}\n", STANDARD.encode(&raw));
    let changed =
        open(&key, "ntfy_token", tampered.as_bytes(), "ntfy_token.sealed").expect_err("tampered");
    assert!(changed.contains("does not open"), "{changed}");

    for err in [renamed, wrong_key, changed] {
        assert!(!err.contains(&value), "an error holds the value: {err}");
        assert!(
            !err.contains(&private_hex(&key)),
            "an error holds the key: {err}"
        );
        assert!(
            !err.contains(&private_hex(&other)),
            "an error holds the key: {err}"
        );
    }
}

#[test]
fn malformed_sealed_text_is_refused_without_echo() {
    let key = SealKey::generate();
    let value = canary();
    let id = key.public().key_id();
    let cases = [
        value.clone(),
        format!("{SEALED_PREFIX}{value}"),
        format!("{SEALED_PREFIX}{id}"),
        format!("{SEALED_PREFIX}{id}:{value}"),
        format!(
            "{SEALED_PREFIX}{}:{}",
            id.to_uppercase(),
            STANDARD.encode([0u8; 64])
        ),
        format!("{SEALED_PREFIX}{id}:{}", STANDARD.encode([0u8; 48])),
        // A low-order ephemeral key agrees no secret.
        format!("{SEALED_PREFIX}{id}:{}", STANDARD.encode([0u8; 64])),
    ];
    for case in cases {
        let err = open(&key, "ntfy_token", case.as_bytes(), "ntfy_token.sealed").expect_err(&case);
        assert!(err.starts_with("ntfy_token.sealed: "), "{err}");
        assert!(!err.contains(&value), "an error holds the input: {err}");
    }
}

#[test]
fn key_text_round_trips_and_errors_do_not_quote_it() {
    let key = SealKey::generate();
    let text = key.encode();
    let back = SealKey::parse(format!("{}\r\n", text.as_str()).as_bytes()).expect("parses");
    assert!(back.public() == key.public());

    let public = key.public().encode();
    assert!(SealPub::parse(&format!("{public}\n")).expect("pub") == key.public());

    let hex = private_hex(&key);
    for bad in [
        hex.clone(),
        format!("{PUB_PREFIX}{hex}"),
        format!("{KEY_PREFIX}{}", &hex[..62]),
    ] {
        let err = match SealKey::parse(bad.as_bytes()) {
            Ok(_) => panic!("accepted a bad key"),
            Err(err) => err,
        };
        assert!(!err.contains(&hex[..62]), "an error quotes the key: {err}");
    }
    let err = SealPub::parse(text.as_str()).expect_err("private key as public");
    assert!(err.contains("private"), "{err}");
    assert!(!err.contains(&hex), "an error quotes the key: {err}");
    assert!(SealPub::parse(&hex).is_err());
    // All zeros is a low-order point: nothing can be sealed to it.
    let zero = SealPub::parse(&format!("{PUB_PREFIX}{}", "0".repeat(64))).expect("parses");
    assert!(seal(&zero, "ntfy_token", b"x").is_err());
}

#[test]
fn names_follow_the_credential_rules() {
    assert!(check_name("items.json").is_ok());
    assert!(check_name("example-api.token").is_ok());
    assert!(check_name(KEY_FILE).is_err());
    assert!(check_name("ntfy_token.sealed").is_err());
    assert!(check_name("../ntfy_token").is_err());
    assert!(check_name("").is_err());
    let key = SealKey::generate();
    assert!(seal(&key.public(), "ntfy_token", b"").is_err());
    assert!(seal(&key.public(), "ntfy_token", &vec![b'a'; MAX_VALUE + 1]).is_err());
    let big = seal(&key.public(), "items.json", &vec![b'a'; MAX_VALUE]).expect("largest");
    assert!(big.len() as u64 <= MAX_SEALED);
}

#[test]
fn read_if_sealed_finds_the_sealed_file_and_fails_closed() {
    let dir = temp_dir("sealed-read");
    let value = canary();
    assert!(read_if_sealed(&dir, "ntfy_token").expect("none").is_none());

    let key = seal_into(&dir, "ntfy_token", &value);
    let opened = read_if_sealed(&dir, "ntfy_token")
        .expect("read")
        .expect("sealed");
    assert_eq!(opened.as_slice(), value.as_bytes());

    let mut errors = Vec::new();

    // A plain copy beside the sealed one.
    write_private(&dir.join("ntfy_token"), value.as_bytes());
    let both = read_if_sealed(&dir, "ntfy_token").expect_err("both");
    assert!(both.contains("both exist"), "{both}");
    errors.push(both);
    std::fs::remove_file(dir.join("ntfy_token")).expect("rm");

    // The sealed file readable by others.
    let sealed = dir.join("ntfy_token.sealed");
    std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let wide = read_if_sealed(&dir, "ntfy_token").expect_err("mode");
    assert!(wide.contains("refused"), "{wide}");
    errors.push(wide);
    std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    // The key as a symlink to a copy outside.
    let outside = temp_dir("sealed-read-outside").join("key");
    std::fs::rename(dir.join(KEY_FILE), &outside).expect("move key");
    symlink(&outside, dir.join(KEY_FILE)).expect("symlink");
    let linked = read_if_sealed(&dir, "ntfy_token").expect_err("symlink");
    assert!(linked.contains("seal_key: refused"), "{linked}");
    errors.push(linked);
    std::fs::remove_file(dir.join(KEY_FILE)).expect("rm link");

    let missing = read_if_sealed(&dir, "ntfy_token").expect_err("no key");
    assert!(missing.contains("seal_key: missing"), "{missing}");
    errors.push(missing);

    // A key from another seal.
    let other = SealKey::generate();
    write_private(&dir.join(KEY_FILE), other.encode().as_bytes());
    let rotated = read_if_sealed(&dir, "ntfy_token").expect_err("other key");
    assert!(rotated.contains("sealed for key"), "{rotated}");
    errors.push(rotated);

    for err in &errors {
        assert!(!err.contains(&value), "an error holds the value: {err}");
        assert!(
            !err.contains(&private_hex(&key)),
            "an error holds the key: {err}"
        );
        assert!(
            !err.contains(&private_hex(&other)),
            "an error holds the key: {err}"
        );
    }
}

#[test]
fn a_plain_file_with_sealed_text_is_refused() {
    let key = SealKey::generate();
    let text = seal(&key.public(), "ntfy_token", b"value").expect("seal");
    let err = refuse_sealed_text("ntfy_token", text.as_bytes()).expect_err("sealed text");
    assert!(err.contains("ntfy_token.sealed"), "{err}");
    assert!(refuse_sealed_text("ntfy_token", b"plain-token").is_ok());
}

struct Ran {
    code: u8,
    stdout: String,
    stderr: String,
}

fn cli(name: &str, args: &[&str], io: &Io, stdin: &[u8]) -> Ran {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = super::run(
        "boopie",
        name,
        &args,
        io,
        &mut &stdin[..],
        &mut stdout,
        &mut stderr,
    );
    Ran {
        code,
        stdout: String::from_utf8(stdout).expect("utf-8"),
        stderr: String::from_utf8(stderr).expect("utf-8"),
    }
}

fn piped(creds: Option<&Path>) -> Io {
    Io {
        stdin_tty: false,
        stdout_tty: false,
        creds: creds.map(Path::to_path_buf),
    }
}

#[test]
fn seal_key_prints_the_private_key_only_to_a_redirected_stdout() {
    let made = cli("seal-key", &[], &piped(None), b"");
    assert_eq!(made.code, exit::OK, "{}", made.stderr);
    let key = SealKey::parse(made.stdout.as_bytes()).expect("private key on stdout");
    assert_eq!(made.stderr.trim(), key.public().encode());
    assert!(
        !made.stderr.contains(&private_hex(&key)),
        "the private key reached stderr"
    );

    let derived = cli("seal-pub", &[], &piped(None), made.stdout.as_bytes());
    assert_eq!(derived.code, exit::OK, "{}", derived.stderr);
    assert_eq!(derived.stdout.trim(), key.public().encode());
    assert!(derived.stderr.is_empty());
    assert!(!derived.stdout.contains(&private_hex(&key)));

    let tty = Io {
        stdout_tty: true,
        ..piped(None)
    };
    let refused = cli("seal-key", &[], &tty, b"");
    assert_eq!(refused.code, exit::USAGE);
    assert!(refused.stdout.is_empty(), "printed a key to a terminal");

    let bad = cli("seal-pub", &[], &piped(None), b"not a key");
    assert_eq!(bad.code, exit::ERROR);
    assert!(!bad.stderr.contains("not a key"), "{}", bad.stderr);
}

#[test]
fn seal_reads_the_value_from_stdin_and_never_prints_it() {
    let key = SealKey::generate();
    let public = key.public().encode();
    let value = canary();
    let sealed = cli(
        "seal",
        &["--to", &public, "ntfy_token"],
        &piped(None),
        value.as_bytes(),
    );
    assert_eq!(sealed.code, exit::OK, "{}", sealed.stderr);
    assert!(sealed.stderr.is_empty(), "{}", sealed.stderr);
    assert!(!sealed.stdout.contains(&value), "the value reached stdout");
    let opened = open(&key, "ntfy_token", sealed.stdout.as_bytes(), "f").expect("opens");
    assert_eq!(opened.as_slice(), value.as_bytes());

    let mut runs = Vec::new();
    let tty = Io {
        stdin_tty: true,
        ..piped(None)
    };
    runs.push(cli(
        "seal",
        &["--to", &public, "ntfy_token"],
        &tty,
        value.as_bytes(),
    ));
    runs.push(cli("seal", &["ntfy_token"], &piped(None), value.as_bytes()));
    runs.push(cli(
        "seal",
        &["--to", &public],
        &piped(None),
        value.as_bytes(),
    ));
    runs.push(cli(
        "seal",
        &["--to", &public, "seal_key"],
        &piped(None),
        value.as_bytes(),
    ));
    runs.push(cli(
        "seal",
        &["--to", &public, "x.sealed"],
        &piped(None),
        value.as_bytes(),
    ));
    runs.push(cli(
        "seal",
        &["--to", &public, "a", "b"],
        &piped(None),
        value.as_bytes(),
    ));
    runs.push(cli(
        "seal",
        &["--to", &public, "ntfy_token"],
        &piped(None),
        b"",
    ));
    // The value given as an argument is never taken.
    runs.push(cli(
        "seal",
        &["--to", &public, "ntfy_token", &value],
        &piped(None),
        b"",
    ));
    let private = key.encode();
    runs.push(cli(
        "seal",
        &["--to", private.as_str(), "ntfy_token"],
        &piped(None),
        value.as_bytes(),
    ));
    for ran in &runs {
        assert_eq!(ran.code, exit::USAGE, "{}", ran.stderr);
        assert!(ran.stdout.is_empty(), "{}", ran.stdout);
        assert!(
            !ran.stderr.contains(&value),
            "an error holds the value: {}",
            ran.stderr
        );
        assert!(
            !ran.stderr.contains(&private_hex(&key)),
            "an error holds the key: {}",
            ran.stderr
        );
    }
}

#[test]
fn reseal_moves_a_file_to_a_new_key_without_printing_the_value() {
    let creds = temp_dir("sealed-reseal");
    let value = canary();
    let old = seal_into(&creds, "items.json", &value);
    let sealed = std::fs::read(creds.join("items.json.sealed")).expect("sealed");
    let new = SealKey::generate();
    let new_public = new.public().encode();

    let moved = cli(
        "reseal",
        &["--to", &new_public, "items.json"],
        &piped(Some(&creds)),
        &sealed,
    );
    assert_eq!(moved.code, exit::OK, "{}", moved.stderr);
    assert!(!moved.stdout.contains(&value), "the value reached stdout");
    assert!(moved.stderr.is_empty());
    let opened = open(&new, "items.json", moved.stdout.as_bytes(), "f").expect("new key opens");
    assert_eq!(opened.as_slice(), value.as_bytes());
    assert!(open(&old, "items.json", moved.stdout.as_bytes(), "f").is_err());

    let mut runs = vec![
        cli(
            "reseal",
            &["--to", &new_public, "items.json"],
            &piped(None),
            &sealed,
        ),
        cli(
            "reseal",
            &["--to", &new_public, "psks.json"],
            &piped(Some(&creds)),
            &sealed,
        ),
        cli(
            "reseal",
            &["--to", &new_public, "items.json"],
            &piped(Some(&creds)),
            value.as_bytes(),
        ),
    ];
    // After the key moved, the old file no longer opens.
    write_private(&creds.join(KEY_FILE), new.encode().as_bytes());
    runs.push(cli(
        "reseal",
        &["--to", &new_public, "items.json"],
        &piped(Some(&creds)),
        &sealed,
    ));
    for ran in &runs {
        assert_ne!(ran.code, exit::OK);
        assert!(ran.stdout.is_empty(), "{}", ran.stdout);
        assert!(
            !ran.stderr.contains(&value),
            "an error holds the value: {}",
            ran.stderr
        );
        assert!(!ran.stderr.contains(&private_hex(&old)), "{}", ran.stderr);
        assert!(!ran.stderr.contains(&private_hex(&new)), "{}", ran.stderr);
    }
}
