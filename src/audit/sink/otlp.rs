//! OTLP/HTTP JSON. The collector receives the original line as a string, not
//! a parsed object whose key order or escaping may change on export.
use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, header};
use reqwest::{Client, Url};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{AuditSink, Line, SinkError};
use crate::safe_file::{self, ReadFile};
use crate::sealed;

const HEADERS: &str = "audit_otlp_headers";
const BAD_HEADERS: &str = "audit_otlp_headers: expected up to eight distinct Name: value lines";

fn headers(dir: &Path) -> Result<HeaderMap, String> {
    // Unlike a one-line service credential, this may contain LF separators.
    let bytes = match sealed::read_if_sealed(dir, HEADERS)? {
        Some(bytes) => bytes,
        None => match safe_file::read_path(&dir.join(HEADERS), 4096)? {
            ReadFile::Missing => return Ok(HeaderMap::new()),
            ReadFile::Skip(_) => return Err("audit_otlp_headers: refused file".into()),
            ReadFile::Bytes(bytes) => Zeroizing::new(bytes),
        },
    };
    sealed::refuse_sealed_text(HEADERS, &bytes)?;
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(BAD_HEADERS.into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| BAD_HEADERS)?;
    let mut result = HeaderMap::new();
    for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
        let (name, value) = line.split_once(':').ok_or(BAD_HEADERS)?;
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| BAD_HEADERS)?;
        let value = value.trim_matches(' ');
        // Never let credentials select a virtual host or change framing.
        if result.len() >= 8
            || result.contains_key(&name)
            || matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "content-type"
                    | "content-encoding"
                    | "transfer-encoding"
                    | "connection"
                    | "upgrade"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "expect"
            )
            || value.is_empty()
            || !value.bytes().all(|b| (32..=126).contains(&b))
        {
            return Err(BAD_HEADERS.into());
        }
        let secret = Bytes::from_owner(Zeroizing::new(value.as_bytes().to_vec()));
        let mut field = HeaderValue::from_maybe_shared(secret).map_err(|_| BAD_HEADERS)?;
        field.set_sensitive(true);
        result.insert(name, field);
    }
    Ok(result)
}

pub(super) struct Otlp {
    app: &'static str,
    url: Url,
    client: Client,
    headers: HeaderMap,
}

impl Otlp {
    pub fn new(app: &'static str, dir: &Path, address: &str) -> Result<Self, String> {
        let invalid = "audit OTLP: expected HTTPS without userinfo, query or fragment";
        let url = Url::parse(address).map_err(|_| invalid)?;
        let authority = address
            .strip_prefix("https://")
            .and_then(|s| s.split('/').next())
            .ok_or(invalid)?;
        if authority.is_empty()
            || authority.contains('@')
            || authority.ends_with(':')
            || address.chars().any(|c| c.is_whitespace() || c.is_control())
            || address.contains('\\')
            || url.host().is_none()
            || url.port() == Some(0)
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(invalid.into());
        }
        let headers = headers(dir)?;
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| "audit OTLP: cannot initialize HTTPS")?;
        Ok(Self {
            app,
            url,
            client,
            headers,
        })
    }

    fn payload(&self, lines: &[Line]) -> Value {
        let records: Vec<_> = lines
            .iter()
            .map(|line| {
                json!({
                    "timeUnixNano": (u128::from(line.record.unix) * 1_000_000_000).to_string(),
                    "body": {"stringValue": line.raw},
                    "attributes": [
                        {"key":"event", "value":{"stringValue":line.record.event}},
                        {"key":"seq", "value":{"intValue":line.record.seq.to_string()}}
                    ]
                })
            })
            .collect();
        json!({"resourceLogs":[{
            "resource":{"attributes":[{"key":"service.name", "value":{"stringValue":self.app}}]},
            "scopeLogs":[{"logRecords":records}]
        }]})
    }
}

// A 200 may still mean records were rejected. Do not checkpoint the batch
// or include the collector's error text in the outage event.
fn accepted(body: &[u8]) -> Result<(), SinkError> {
    let v: Value = serde_json::from_slice(body).map_err(|_| SinkError::Response)?;
    if !v.is_object() {
        return Err(SinkError::Response);
    }
    if let Some(partial) = v.get("partialSuccess")
        && (!partial.is_object()
            || partial
                .get("rejectedLogRecords")
                .is_some_and(|n| n != 0 && n != "0"))
    {
        return Err(SinkError::Response);
    }
    Ok(())
}

fn transport(err: reqwest::Error) -> SinkError {
    if err.is_timeout() {
        SinkError::Timeout
    } else {
        SinkError::Connect
    }
}

#[async_trait]
impl AuditSink for Otlp {
    fn kind(&self) -> &'static str {
        "otlp"
    }
    async fn send(&self, lines: &[Line]) -> Result<(), SinkError> {
        let mut response = self
            .client
            .post(self.url.clone())
            .headers(self.headers.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(self.payload(lines).to_string())
            .send()
            .await
            .map_err(transport)?;
        if response.status() != 200 {
            return Err(SinkError::Status(response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            if bytes.len() + chunk.len() > 65536 {
                return Err(SinkError::Response);
            }
            bytes.extend_from_slice(&chunk);
        }
        accepted(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::sink::{AuditFile, ReadResult, read_batch};
    use crate::testutil::{seal_file, temp_dir, write_private};
    use std::fs;

    #[test]
    fn sealed_sensitive_headers_do_not_enter_payload_or_audit() {
        let dir = temp_dir("otlp");
        let marker = "private-marker";
        seal_file(
            &dir,
            &sealed::SealKey::generate(),
            HEADERS,
            format!("Authorization: Bearer {marker}\nX-Token: {marker}\n").as_bytes(),
        );
        let sink = Otlp::new("aac-broker", &dir, "https://example.com/v1/logs").expect("valid");
        assert_eq!(sink.headers.len(), 2);
        assert!(sink.headers.values().all(HeaderValue::is_sensitive));
        let debug = format!("{:?}", sink.headers);
        assert!(debug.contains("Sensitive") && !debug.contains(marker));
        let log = AuditFile::open(&dir).expect("open");
        log.write("start", json!({"sinks":[sink.kind()]}))
            .expect("start");
        let ReadResult::Batch(batch) = read_batch(&log, None, None, 100).expect("batch") else {
            panic!("no records")
        };
        let payload = sink.payload(&batch.lines);
        let record = &payload["resourceLogs"][0]["scopeLogs"][0]["logRecords"][1];
        assert_eq!(record["body"]["stringValue"], batch.lines[1].raw);
        assert_eq!(
            record["timeUnixNano"],
            format!("{}000000000", batch.lines[1].record.unix)
        );
        assert_eq!(record["attributes"][1]["value"]["intValue"], "2");
        assert!(!payload.to_string().contains(marker));
        let text = fs::read_to_string(dir.join("audit.log")).expect("read");
        assert!(!text.contains(marker) && !text.contains("example.com"));
    }

    #[test]
    fn rejects_misconfiguration_without_reflecting_url_or_headers() {
        let dir = temp_dir("invalid");
        for url in [
            "http://example.com/marker",
            "https://marker@example.com",
            "https://example.com/?marker",
            "https://example.com/#marker",
            "https://@example.com/marker",
            "https:///marker",
            "marker",
        ] {
            let Err(e) = Otlp::new("boopie", &dir, url) else {
                panic!("invalid URL")
            };
            assert!(!e.contains("marker"));
        }
        for bad in [
            "X: marker\r\nY: secret",
            "X: marker\n bogus",
            "X: marker\n\n",
            "Bad Name: marker",
            "Host: marker",
            "X: marker\nx: again",
            "A: marker\nB: b\nC: c\nD: d\nE: e\nF: f\nG: g\nH: h\nI: i",
        ] {
            write_private(&dir.join(HEADERS), bad.as_bytes());
            let e = headers(&dir).expect_err("refused header");
            assert!(!e.contains("marker"));
        }
    }

    #[tokio::test]
    async fn collector_errors_do_not_echo_data_or_acknowledge_partial_batches() {
        assert!(accepted(b"{}").is_ok());
        assert!(accepted(br#"{"partialSuccess":{"rejectedLogRecords":"0"}}"#).is_ok());
        for bad in [
            b"marker".as_slice(),
            br#"{"partialSuccess":{"rejectedLogRecords":"1","errorMessage":"marker"}}"#,
        ] {
            assert_eq!(accepted(bad).expect_err("reject").to_string(), "response");
        }
        let err = Client::new()
            .get("marker")
            .send()
            .await
            .expect_err("invalid");
        assert_eq!(transport(err).to_string(), "connect");
    }
}
