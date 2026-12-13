use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// A fresh private directory under the system temp dir.
pub fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("aac-broker-tests")
        .join(format!("{name}-{}", crate::util::random_hex(8)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    dir
}
