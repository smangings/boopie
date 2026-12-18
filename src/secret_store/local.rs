//! Local readers. Never derive a file name from a requested secret name.
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use super::*;

#[cfg(test)]
mod tests;

struct Credentials {
    dir: PathBuf,
    names: HashMap<String, String>,
}

pub(super) fn credentials(dir: &Path, names: HashMap<String, String>) -> Result<Source, String> {
    if names.is_empty()
        || !names
            .iter()
            .all(|(name, file)| valid_env_name(name) && dedicated(file, "store-value-"))
    {
        return Err(INVALID.into());
    }
    Ok(Arc::new(Credentials {
        dir: dir.into(),
        names,
    }))
}

impl SecretSource for Credentials {
    fn supports(&self, name: &str) -> bool {
        self.names.contains_key(name)
    }

    fn fetch<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Secret, String>> + Send + 'a>> {
        Box::pin(async move {
            let file = self.names.get(name).ok_or(UNAVAILABLE)?;
            let value = credential(&self.dir, file).map_err(|_| UNAVAILABLE)?;
            if !acceptable(&value) {
                return Err(UNAVAILABLE.into());
            }
            Ok(value)
        })
    }
}

struct Encrypted {
    file: PathBuf,
    key: Secret,
}

pub(super) fn encrypted(dir: &Path, file: PathBuf, age_key_file: String) -> Result<Source, String> {
    if !file.is_absolute()
        || file.file_name().is_none()
        || file
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        || !dedicated(&age_key_file, "store-age-")
    {
        return Err(INVALID.into());
    }
    let key = credential(dir, &age_key_file).map_err(|_| "cannot read private secret-store key")?;
    // Only native age identities. Do not allow plugins or command references.
    let mut identities = key
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .peekable();
    if identities.peek().is_none()
        || !identities.all(|line| {
            line.strip_prefix("AGE-SECRET-KEY-1")
                .or_else(|| line.strip_prefix("AGE-SECRET-KEY-PQ-1"))
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        })
    {
        return Err(INVALID.into());
    }
    Ok(Arc::new(Encrypted { file, key }))
}

impl SecretSource for Encrypted {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Secret, String>> + Send + 'a>> {
        Box::pin(async move {
            self.read(name, Path::new("/usr/bin/sops"), TIMEOUT)
                .await
                .map_err(|_| UNAVAILABLE.into())
        })
    }
}

impl Encrypted {
    async fn read(&self, name: &str, executable: &Path, timeout: Duration) -> Result<Secret, ()> {
        if !valid_env_name(name) {
            return Err(());
        }
        let input = private(&self.file, MAX_OUTPUT as u64)?;
        let mut entries = object(&input)?;
        let metadata = object(entries.remove("sops").ok_or(())?.get().as_bytes())?;
        // Refuse other key services before invoking the decryptor. Only flat
        // encrypted maps are supported; let SOPS verify the MAC and ciphertext.
        if !metadata.contains_key("age")
            || !metadata.contains_key("mac")
            || !metadata.iter().all(|(key, raw)| match key.as_str() {
                "age" | "mac" | "lastmodified" | "version" | "unencrypted_suffix" => true,
                "kms" | "gcp_kms" | "azure_kv" | "hc_vault" | "pgp" => raw.get() == "[]",
                _ => false,
            })
            || !entries.contains_key(name)
            || !entries
                .iter()
                .all(|(key, value)| valid_env_name(key) && value.get().starts_with("\"ENC["))
        {
            return Err(());
        }
        let output = decrypt(executable, &self.key, &input, timeout).await?;
        let values = object(&output)?;
        if values.len() != entries.len()
            || !values
                .iter()
                .all(|(key, value)| entries.contains_key(key) && value.get().starts_with('"'))
        {
            return Err(());
        }
        let value = string(values.get(name).ok_or(())?)?;
        if !acceptable(&value) {
            return Err(());
        }
        Ok(value)
    }
}

async fn decrypt(bin: &Path, key: &str, input: &[u8], timeout: Duration) -> Result<Bytes, ()> {
    let mut child = Command::new(bin)
        .args(["decrypt", "--input-type", "json", "--output-type", "json"])
        .current_dir("/")
        .env_clear()
        .env("SOPS_AGE_KEY", key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| ())?;
    let run = async {
        let mut stdin = child.stdin.take().ok_or(())?;
        let stdout = child.stdout.take().ok_or(())?;
        let mut output = Zeroizing::new(Vec::with_capacity(MAX_OUTPUT + 1));
        let write = async move {
            stdin.write_all(input).await.map_err(|_| ())?;
            drop(stdin);
            Ok(())
        };
        let read = async {
            stdout
                .take(MAX_OUTPUT as u64 + 1)
                .read_to_end(&mut output)
                .await
                .map_err(|_| ())?;
            (output.len() <= MAX_OUTPUT).then_some(()).ok_or(())
        };
        tokio::try_join!(write, read)?;
        if !child.wait().await.map_err(|_| ())?.success() {
            return Err(());
        }
        Ok(output)
    };
    match tokio::time::timeout(timeout, run).await {
        Ok(Ok(bytes)) => Ok(bytes),
        _ => {
            // kill() waits for exit; kill_on_drop also covers cancellation.
            let _ = child.kill().await;
            Err(())
        }
    }
}
