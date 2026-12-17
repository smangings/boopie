//! Matrix client-server API. This is not an encryption client. Check room
//! state before *each* send (including retries); never retry as plaintext
//! when the state cannot be verified or encryption is enabled.

use reqwest::{
    Url,
    header::{AUTHORIZATION, HeaderValue},
};
use serde::Deserialize;
use serde_json::json;

use super::{Deliver, Endpoint, Failure, Notice, Push, auth, config, json_request, send};

pub(in crate::push) struct Matrix {
    pub(super) endpoint: Endpoint,
    room: String,
    auth: HeaderValue,
}

impl Matrix {
    pub(in crate::push) fn new(data: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            url: String,
            token: String,
            room: String,
        }
        let c: Config = config(data)?;
        let endpoint = Endpoint::new(&c.url)?;
        if endpoint.url.query().is_some()
            || !c.room.starts_with('!')
            || !(2..=255).contains(&c.room.len())
            || !c.room.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("expected a homeserver base URL and a room ID starting with !".into());
        }
        Ok(Self {
            endpoint,
            room: c.room,
            auth: auth("Bearer ", &c.token)?,
        })
    }

    fn url(&self, suffix: &[&str]) -> Result<Url, Failure> {
        let mut url = self.endpoint.url.clone();
        url.path_segments_mut()
            .map_err(|_| Failure::Other)?
            .pop_if_empty()
            .extend(["_matrix", "client", "v3", "rooms", &self.room])
            .extend(suffix);
        Ok(url)
    }

    async fn require_plain_room(&self) -> Result<(), Failure> {
        #[derive(Deserialize)]
        struct Event {
            #[serde(rename = "type")]
            kind: String,
        }
        let req = self
            .endpoint
            .client
            .get(self.url(&["state"])?)
            .header(AUTHORIZATION, self.auth.clone());
        let mut response = send(req).await?;
        // A partial response is not evidence that the room lacks encryption.
        if response.status() != reqwest::StatusCode::OK
            || response
                .headers()
                .contains_key(reqwest::header::CONTENT_RANGE)
        {
            return Err(Failure::Other);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Other)? {
            if body.len() + chunk.len() > 1024 * 1024 {
                return Err(Failure::Other);
            }
            body.extend_from_slice(&chunk);
        }
        let state: Vec<Event> = serde_json::from_slice(&body).map_err(|_| Failure::Other)?;
        if !state.iter().any(|e| e.kind == "m.room.create")
            || state.iter().any(|e| e.kind == "m.room.encryption")
        {
            return Err(Failure::Other);
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Deliver for Matrix {
    fn name(&self) -> &'static str {
        "matrix"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        self.require_plain_room().await?;
        let url = self.url(&["send", "m.room.message", &crate::util::random_hex(16)])?;
        let req = self
            .endpoint
            .client
            .put(url)
            .header(AUTHORIZATION, self.auth.clone());
        json_request(
            req,
            json!({"msgtype":"m.text", "body":Notice::new(push).text(), "m.mentions":{}}),
        )
        .await
    }
}
