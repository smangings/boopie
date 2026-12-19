//! One private handshake per permitted call. No upstream identifier is
//! accepted from the requester or reused across calls/credential rotations.

use reqwest::header::HeaderValue;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{MAX_JSON, PROTOCOL, SESSION, VERSION, denied, fail, reply};
use crate::console::proxy::{SCRUB_SLOTS, encoded, ranged, upstream_url};
use crate::console::{
    Console, Decision, Dispatch, ForwardNow, ResponseNote, Stop, body, metrics::ServiceMetrics,
    placement, scrub,
};

fn failed() -> Stop {
    fail(502, Decision::UpstreamError, "MCP upstream failed")
}

struct Peer<'a> {
    console: &'a Console,
    series: &'a ServiceMetrics,
    permit: &'a ForwardNow,
    path: &'a str,
    header: (String, HeaderValue),
}

impl Peer<'_> {
    async fn send(
        &self,
        body: Vec<u8>,
        sid: Option<&HeaderValue>,
        call: bool,
    ) -> Result<reqwest::Response, Stop> {
        let injection = &self.permit.injection;
        let url = upstream_url(&injection.scheme, &injection.host, self.path, "");
        let mut request = self
            .console
            .http()
            .post(url)
            .header(&self.header.0, &self.header.1)
            .header("accept", "application/json, text/event-stream")
            .header("accept-encoding", "identity")
            .header("content-type", "application/json")
            .header(PROTOCOL, VERSION)
            .body(body);
        if let Some(id) = sid {
            request = request.header(SESSION, id);
        }
        let request = request.build().map_err(|_| failed())?;
        // Fence all three sends. Only tools/call counts as a forwarded
        // operation; the handshake cannot spend a second rate budget.
        let Dispatch { guard, alerts, .. } = self
            .console
            .register_dispatch(self.permit, "POST", self.path, call.then_some(u64::MAX))
            .and_then(Dispatch::before_send)
            .ok_or_else(denied)?;
        let (response, ()) = tokio::join!(biased; self.console.http().execute(request), async {
            self.console.enqueue_anomalies(alerts);
        });
        drop(guard);
        let response = response.map_err(|_| failed())?;
        if call {
            self.series.response(response.status().as_u16());
        }
        Ok(response)
    }
}

async fn result(mut response: reqwest::Response, id: u64) -> Result<Value, Stop> {
    let headers = response.headers();
    if response.status() != 200
        || ranged(headers)
        || encoded(headers)
        || response
            .content_length()
            .is_some_and(|n| n > MAX_JSON as u64)
        || headers.get_all("content-type").iter().count() != 1
        || !headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ty| super::json_representation(&[("content-type".into(), ty.into())]))
    {
        return Err(failed());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| failed())? {
        if bytes.len() + chunk.len() > MAX_JSON {
            return Err(failed());
        }
        bytes.extend_from_slice(&chunk);
    }
    let mut rpc = body::parse_json(&bytes).ok_or_else(failed)?;
    if rpc["jsonrpc"] != "2.0"
        || rpc["id"] != id
        || rpc.get("error").is_some()
        || rpc.get("method").is_some()
        || !rpc["result"].is_object()
    {
        return Err(failed());
    }
    Ok(rpc["result"].take())
}

pub(super) async fn call(
    console: &Console,
    series: &ServiceMetrics,
    permit: &ForwardNow,
    path: &str,
    payload: Vec<u8>,
    id: &Value,
) -> Result<Value, Stop> {
    if !console.fence(permit, "POST", path) {
        return Err(denied());
    }
    let injection = &permit.injection;
    let credential = &injection.credential;
    let unavailable = || {
        console.note_credential_error(&permit.session_id, injection, "MCP credential unavailable");
        fail(
            502,
            Decision::CredentialUnavailable,
            "credential unavailable",
        )
    };
    let value = console
        .scalar_value(credential, &permit.session_id)
        .await
        .map_err(|_| unavailable())?;
    if value.len() < scrub::MIN_VALUE_LEN || **value != value.trim() {
        return Err(unavailable());
    }
    let header = placement::place(&credential.placement, &value, path, "")
        .ok()
        .and_then(|p| p.header)
        .ok_or_else(unavailable)?;
    let mut scrubber =
        scrub::Scrubber::new(&credential.placement, &value, injection.scrub_patterns);
    let peer = Peer {
        console,
        series,
        permit,
        path,
        header,
    };
    let _timer = series.duration.timer();
    let init = json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
        "protocolVersion":VERSION,"capabilities":{},
        "clientInfo":{"name":"boopie","version":env!("CARGO_PKG_VERSION")}}});
    let response = peer
        .send(init.to_string().into_bytes(), None, false)
        .await?;
    let mut ids = response.headers().get_all(SESSION).iter();
    let mut sid = ids.next().cloned();
    if let Some(id) = &mut sid {
        id.set_sensitive(true);
        let text = id.to_str().map_err(|_| failed())?;
        if ids.next().is_some()
            || !(scrub::MIN_VALUE_LEN..=256).contains(&text.len())
            || !text.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(failed());
        }
        scrubber.add(text);
    }
    let init = result(response, 1).await?;
    if init["protocolVersion"] != VERSION || !init["capabilities"]["tools"].is_object() {
        return Err(failed());
    }
    let ready = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let response = peer.send(ready.to_vec(), sid.as_ref(), false).await?;
    if response.status() != 202 {
        return Err(failed());
    }
    drop(response);
    let response = peer.send(payload, sid.as_ref(), true).await?;
    let result = result(response, 2).await?;
    // Rebuild only successful text blocks. Never relay errors, metadata,
    // headers, resource links or executable protocol messages.
    if result.get("isError").is_some_and(|v| v != false) {
        return Err(failed());
    }
    let mut blocks = Vec::new();
    let mut text = Zeroizing::new(String::new());
    for item in result["content"].as_array().ok_or_else(failed)? {
        if item["type"] != "text" {
            return Err(failed());
        }
        let part = item["text"].as_str().ok_or_else(failed)?;
        text.push_str(part);
        blocks.push(json!({"type":"text","text":part}));
    }
    let response = reply(id, json!({"content":blocks}));
    let bytes = Zeroizing::new(response.to_string());
    // Check both decoded text (including adjacent blocks) and the actual
    // wire encoding. Refuse the entire result rather than edit JSON syntax.
    let slot = SCRUB_SLOTS.acquire().await.map_err(|_| failed())?;
    let found = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut found = scrub::Redactions::default();
        if scrubber.scrub(text.as_bytes(), &mut found).is_none() {
            scrubber.scrub(bytes.as_bytes(), &mut found);
        }
        found
    })
    .await
    .map_err(|_| failed())?;
    if found.total() > 0 {
        console.note_scrubbed(
            ResponseNote {
                session_id: &permit.session_id,
                injection,
                method: "POST",
                path,
                status: 200,
            },
            &found,
        );
        return Err(failed());
    }
    Ok(response)
}
