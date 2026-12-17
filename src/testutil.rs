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

/// Write `bytes` to `path`, mode 0600.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("file");
    file.write_all(bytes).expect("write");
}

/// Put `key` in `dir` as `seal_key`, and `value` there as `<name>.sealed`.
pub fn seal_file(dir: &std::path::Path, key: &crate::sealed::SealKey, name: &str, value: &[u8]) {
    use crate::sealed::{KEY_FILE, SUFFIX, seal};
    write_private(&dir.join(KEY_FILE), key.encode().as_bytes());
    let text = seal(&key.public(), name, value).expect("seal");
    write_private(&dir.join(format!("{name}{SUFFIX}")), text.as_bytes());
}
