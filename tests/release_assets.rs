//! Exercise the tag-only release upload list without publishing anything.
use std::{fs, process::Command};

#[test]
fn uploads_each_signed_asset_once_and_nothing_else() -> std::io::Result<()> {
    let dir = std::env::temp_dir().join(format!("release-assets-{}", rand::random::<u64>()));
    fs::create_dir(&dir)?;
    let binary = "boopie-v0.2.0-x86_64-unknown-linux-gnu";
    let archive = format!("{binary}.tar.gz");
    let manifest = dir.join("SHA256SUMS");
    let hash = "a".repeat(64);
    let sums = format!("{hash}  {archive}\n{hash}  {binary}\n");
    fs::write(&manifest, &sums)?;
    for name in [binary, &archive, "SHA256SUMS.sig"] {
        fs::write(dir.join(name), b"asset")?;
    }
    let list = || {
        Command::new("scripts/release-assets")
            .arg(&dir)
            .output()
            .expect("run release-assets")
    };
    let out = list();
    assert!(out.status.success(), "{:?}", out.stderr);
    let mut got: Vec<_> = String::from_utf8(out.stdout)
        .expect("UTF-8 list")
        .lines()
        .map(std::path::PathBuf::from)
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            manifest.clone(),
            dir.join("SHA256SUMS.sig"),
            dir.join(binary),
            dir.join(&archive)
        ]
    );

    let refused = || {
        let out = list();
        assert!(!out.status.success() && out.stdout.is_empty());
    };
    fs::write(&manifest, format!("{sums}{hash}  {binary}\n"))?;
    refused();
    fs::write(&manifest, sums)?;
    fs::write(dir.join(".extra"), b"not signed")?;
    refused();
    fs::remove_file(dir.join(".extra"))?;
    fs::remove_file(dir.join(binary))?;
    refused();
    fs::remove_dir_all(dir)
}
