//! TLS session bootstrap client. The local process-bound issuer also reuses
//! the machine key reader. Never print a response, URL or key.
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::safe_file::{self, ReadFile};

#[cfg(test)]
mod tests;

pub(crate) const START: &str = "/connect/start";
pub(crate) const POLL: &str = "/connect/poll";
pub(crate) const CREATE: &str = "/sessions/create";
pub(crate) const RUN: &str = "/sessions/run";
pub(crate) const END: &str = "/sessions/end";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RunScope {
    VaultDefault,
    Services(Vec<String>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Run<'a> {
    pub key: &'a str,
    pub scope: RunScope,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct End<'a> {
    pub token: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Create<'a> {
    pub key: &'a str,
    pub services: Vec<String>,
    pub hours: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Poll<'a> {
    pub id: &'a str,
    pub secret: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket<'a> {
    id: &'a str,
    secret: &'a str,
    code: &'a str,
}

pub(crate) fn valid_token(text: &str) -> bool {
    text.len() == 64 && lower_hex(text)
}
fn lower_hex(text: &str) -> bool {
    text.bytes().all(|c| matches!(c,b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug)]
pub enum Error {
    Usage(&'static str),
    Failed(&'static str),
    Temporary(&'static str),
    Denied,
}

use Error::{Denied, Failed, Temporary, Usage};

// `is_connect()` also covers invalid certificates. Only retry known transport
// failures, never arbitrary TLS, protocol or response validation errors.
fn transport_error(err: reqwest::Error) -> Error {
    use std::io::ErrorKind::*;
    const MESSAGE: &str = "cannot reach the session issuer over HTTPS";
    if err.is_timeout() {
        return Temporary(MESSAGE);
    }
    let mut cause: &(dyn std::error::Error + 'static) = &err;
    while let Some(source) = cause.source() {
        if source.downcast_ref::<std::io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                ConnectionRefused
                    | ConnectionReset
                    | ConnectionAborted
                    | BrokenPipe
                    | UnexpectedEof
                    | NetworkUnreachable
                    | HostUnreachable
                    | TimedOut
                    | Interrupted
            )
        }) || source
            .downcast_ref::<hyper::Error>()
            .is_some_and(|e| e.is_incomplete_message() || e.is_closed())
        {
            return Temporary(MESSAGE);
        }
        cause = source;
    }
    Failed(MESSAGE)
}

async fn wait_for_token(
    mut poll: impl AsyncFnMut() -> Result<Option<Zeroizing<String>>, Error>,
) -> Result<Zeroizing<String>, Error> {
    // A failed reply may already have consumed the ticket. Never restart or
    // extend the deadline; the same ticket can only redeem once.
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut delay = 2;
        let mut backoff = 2;
        loop {
            tokio::time::sleep(Duration::from_secs(delay)).await;
            match poll().await {
                Ok(Some(token)) => return Ok(token),
                Ok(None) => {
                    delay = 2;
                    backoff = 2;
                }
                Err(Temporary(_)) => {
                    delay = backoff;
                    backoff = (backoff * 2).min(8);
                }
                Err(err) => return Err(err),
            }
        }
    })
    .await
    .map_err(|_| Denied)?
}

pub struct Client {
    http: reqwest::Client,
    origin: String,
}

impl Client {
    pub(crate) fn from_env() -> Result<Self, Error> {
        let origin =
            std::env::var("BOOPIE_ISSUER_URL").map_err(|_| Usage("set BOOPIE_ISSUER_URL"))?;
        let ca = std::env::var_os("BOOPIE_ISSUER_CA_FILE").map(PathBuf::from);
        Self::new(origin, ca.as_deref())
    }

    pub fn new(origin: String, ca: Option<&Path>) -> Result<Self, Error> {
        crate::config::check_origin(&origin)
            .map_err(|_| Usage("BOOPIE_ISSUER_URL must be an HTTPS origin"))?;
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(12));
        if let Some(path) = ca {
            let bytes = std::fs::read(path).map_err(|_| Failed("cannot read issuer CA"))?;
            let root =
                reqwest::Certificate::from_pem(&bytes).map_err(|_| Failed("invalid issuer CA"))?;
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(root);
        }
        let http = builder
            .build()
            .map_err(|_| Failed("cannot initialize HTTPS"))?;
        Ok(Self { http, origin })
    }

    async fn post(
        &self,
        path: &str,
        input: impl Serialize,
    ) -> Result<Option<Zeroizing<String>>, Error> {
        let body = serde_json::to_vec(&input).map_err(|_| Failed("invalid request"))?;
        let mut res = self
            .http
            .post(format!("{}{path}", self.origin))
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(transport_error)?;
        match res.status() {
            StatusCode::NO_CONTENT if path == END => return Ok(None),
            StatusCode::ACCEPTED if path == POLL => (),
            StatusCode::FORBIDDEN => return Err(Denied),
            StatusCode::TOO_MANY_REQUESTS => return Err(Temporary("issuer rate limit reached")),
            StatusCode::OK if path != END => (),
            _ => return Err(Failed("unexpected issuer status")),
        }
        let invalid = Failed("invalid issuer response");
        let mut bytes = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(transport_error)? {
            if bytes.len() + chunk.len() > 1024 {
                return Err(invalid);
            }
            bytes.extend_from_slice(&chunk);
        }
        if res.status() == StatusCode::ACCEPTED {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(invalid)
            };
        }
        let text = Zeroizing::new(String::from_utf8(bytes).map_err(|_| invalid)?);
        if path != START && !valid_token(&text) {
            return Err(Failed("invalid session token"));
        }
        Ok(Some(text))
    }

    pub async fn create(
        &self,
        file: &Path,
        services: Vec<String>,
        hours: u64,
    ) -> Result<Zeroizing<String>, Error> {
        let key = Self::machine_key(file)?;
        self.post(
            CREATE,
            Create {
                key: &key,
                services,
                hours,
            },
        )
        .await?
        .ok_or(Denied)
    }

    pub(crate) async fn start_run(
        &self,
        file: &Path,
        scope: RunScope,
    ) -> Result<Zeroizing<String>, Error> {
        let key = Self::machine_key(file)?;
        self.post(RUN, Run { key: &key, scope })
            .await?
            .ok_or(Denied)
    }

    pub(crate) async fn end_run(&self, token: &str) -> Result<(), Error> {
        // Only END is idempotent. The caller also bounds total cleanup time.
        for delay in [250, 500, 1000] {
            match self.post(END, End { token }).await {
                Err(Temporary(_)) => tokio::time::sleep(Duration::from_millis(delay)).await,
                result => return result.map(|_| ()),
            }
        }
        self.post(END, End { token }).await.map(|_| ())
    }

    pub(crate) fn preflight_run(file: &Path) -> Result<(), Error> {
        Self::machine_key(file)?;
        Self::from_env()?;
        Ok(())
    }

    pub(crate) fn machine_key(file: &Path) -> Result<Zeroizing<String>, Error> {
        let invalid = Failed("expected a private machine key file");
        let Ok(ReadFile::Bytes(bytes)) = safe_file::read_path(file, 70) else {
            return Err(invalid);
        };
        let bytes = Zeroizing::new(bytes);
        let key = std::str::from_utf8(&bytes)
            .unwrap_or_default()
            .trim_end_matches(['\r', '\n']);
        if !key.strip_prefix("bmk_").is_some_and(valid_token) {
            return Err(invalid);
        }
        Ok(Zeroizing::new(key.to_owned()))
    }

    pub async fn connect(&self, show: impl FnOnce(&str)) -> Result<Zeroizing<String>, Error> {
        let raw = self
            .post(START, serde_json::json!({}))
            .await?
            .ok_or(Denied)?;
        let ticket: Ticket =
            serde_json::from_str(&raw).map_err(|_| Failed("invalid connect response"))?;
        if ticket.id.len() != 32
            || !lower_hex(ticket.id)
            || ticket.code.len() != 8
            || !lower_hex(ticket.code)
            || !valid_token(ticket.secret)
        {
            return Err(Failed("invalid connect response"));
        }
        show(ticket.code);
        wait_for_token(async || {
            self.post(
                POLL,
                Poll {
                    id: ticket.id,
                    secret: ticket.secret,
                },
            )
            .await
        })
        .await
    }
}

pub async fn command(name: &str, args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let mut args = args.map(|word| {
        word.into_string()
            .map_err(|_| Usage("arguments must be UTF-8"))
    });
    let mut services = Vec::new();
    let mut hours = None;
    if name == "sessions" {
        if args.next().transpose()?.as_deref() != Some("create") {
            return Err(Usage("expected sessions create"));
        }
        while let Some(flag) = args.next() {
            let value = args.next().ok_or(Usage("missing option value"))??;
            match flag?.as_str() {
                "--service" if crate::secrets::valid_name(&value) => services.push(value),
                "--hours" if hours.is_none() => {
                    hours = Some(
                        value
                            .parse::<u64>()
                            .ok()
                            .filter(|v| (1..=2160).contains(v))
                            .ok_or(Usage("hours must be 1 to 2160"))?,
                    )
                }
                _ => return Err(Usage("expected --service NAME [--hours N]")),
            }
        }
        if services.is_empty() {
            return Err(Usage("specify at least one --service NAME"));
        }
    } else if args.next().is_some() {
        return Err(Usage("connect takes no arguments"));
    }
    let output = PathBuf::from(
        std::env::var_os("BOOPIE_SESSION_FILE").ok_or(Usage("set BOOPIE_SESSION_FILE"))?,
    );
    let bad_path = Failed("BOOPIE_SESSION_FILE must be an absolute path in a private directory");
    let Some((parent, filename)) = output
        .parent()
        .zip(output.file_name().and_then(|s| s.to_str()))
    else {
        return Err(bad_path);
    };
    let Ok(dir) = safe_file::open_dir(parent) else {
        return Err(bad_path);
    };
    if safe_file::require_private_dir(&dir).is_err() {
        return Err(bad_path);
    }
    let client = Client::from_env()?;
    let key = std::env::var_os("BOOPIE_MACHINE_KEY_FILE").map(PathBuf::from);
    if key.as_ref() == Some(&output) {
        return Err(Usage("machine key and session need distinct files"));
    }
    let token = if name == "sessions" {
        let key = key.ok_or(Usage("set BOOPIE_MACHINE_KEY_FILE"))?;
        client.create(&key, services, hours.unwrap_or(1)).await?
    } else {
        client
            .connect(|code| eprintln!("Compare this code with the approval page: {code}"))
            .await?
    };
    safe_file::write_unique_in_dir(&dir, filename, token.as_bytes())
        .map_err(|_| Failed("cannot save session file"))
}
