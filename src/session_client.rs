//! Session bootstrap client. The machine key and poll secret only go in
//! HTTPS bodies. Errors are static: never print a response, URL or key.
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::safe_file::{self, ReadFile};

pub(crate) const START: &str = "/connect/start";
pub(crate) const POLL: &str = "/connect/poll";
pub(crate) const CREATE: &str = "/sessions/create";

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
    Denied,
}

use Error::{Denied, Failed, Usage};

pub struct Client {
    http: reqwest::Client,
    origin: String,
}

impl Client {
    pub fn new(origin: String, ca: Option<&Path>) -> Result<Self, Error> {
        crate::config::check_origin(&origin)
            .map_err(|_| Usage("BOOPIE_ISSUER_URL must be an HTTPS origin"))?;
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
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
            .map_err(|_| Failed("cannot reach the session issuer over HTTPS"))?;
        match res.status() {
            StatusCode::ACCEPTED if path == POLL => return Ok(None),
            StatusCode::FORBIDDEN => return Err(Denied),
            StatusCode::TOO_MANY_REQUESTS => return Err(Failed("issuer rate limit reached")),
            StatusCode::OK => (),
            _ => return Err(Failed("unexpected issuer status")),
        }
        let invalid = Failed("invalid issuer response");
        let mut bytes = Vec::new();
        while let Some(chunk) = res
            .chunk()
            .await
            .map_err(|_| Failed("incomplete issuer response"))?
        {
            if bytes.len() + chunk.len() > 1024 {
                return Err(invalid);
            }
            bytes.extend_from_slice(&chunk);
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
        self.post(
            CREATE,
            Create {
                key,
                services,
                hours,
            },
        )
        .await?
        .ok_or(Denied)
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
        tokio::time::timeout(Duration::from_secs(300), async {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if let Some(token) = self
                    .post(
                        POLL,
                        Poll {
                            id: ticket.id,
                            secret: ticket.secret,
                        },
                    )
                    .await?
                {
                    return Ok(token);
                }
            }
        })
        .await
        .map_err(|_| Denied)?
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
    let origin = std::env::var("BOOPIE_ISSUER_URL").map_err(|_| Usage("set BOOPIE_ISSUER_URL"))?;
    let ca = std::env::var_os("BOOPIE_ISSUER_CA_FILE").map(PathBuf::from);
    let client = Client::new(origin, ca.as_deref())?;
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
