//! A dynamic database role with server-enforced expiry. Cleanup is only
//! best effort: process death or issuer failure must not create a permanent user.
use super::*;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub(super) key: Key,
    issuer: String,
    role: String,
    ttl_secs: u64,
}

#[derive(Deserialize)]
struct Lease {
    lease_id: Secret,
    lease_duration: u64,
    data: Pair,
}

#[derive(Deserialize)]
struct Pair {
    username: Secret,
    password: Secret,
}

pub(in crate::console) struct Revoke {
    endpoint: String,
    token: Secret,
    lease_id: Secret,
}

impl Revoke {
    pub(in crate::console) async fn send(self, http: &Client) {
        let Ok(token) = placement::sensitive(&self.token) else {
            return;
        };
        // The ID was restricted to the exact path plus an opaque name.
        let body = format!(r#"{{"lease_id":"{}"}}"#, self.lease_id.as_str());
        let _ = http
            .put(self.endpoint)
            .header("x-vault-token", token)
            .header("content-type", "application/json")
            .body(body)
            .timeout(Duration::from_secs(2))
            .send()
            .await;
    }
}

impl Database {
    pub(super) fn valid(&self) -> bool {
        origin(&self.issuer)
            && crate::secrets::valid_name(&self.role)
            && (1..=3600).contains(&self.ttl_secs)
    }

    pub(super) async fn issue(
        &self,
        http: &Client,
        request: &mut Request,
        key: Secret,
        patterns: bool,
    ) -> Result<Issued> {
        if !token(&key) {
            return Err(());
        }
        let path = format!("database/creds/{}", self.role);
        let start = unix_now();
        let reply = http
            .get(format!("{}/v1/{path}", self.issuer))
            .header("x-vault-token", placement::sensitive(&key).map_err(|_| ())?)
            .send()
            .await
            .map_err(|_| ())?;
        let lease: Lease = serde_json::from_slice(&response(reply, 200).await?).map_err(|_| ())?;
        if !lease
            .lease_id
            .strip_prefix(&format!("{path}/"))
            .is_some_and(crate::secrets::valid_name)
        {
            return Err(());
        }
        let revoke = Revoke {
            endpoint: format!("{}/v1/sys/leases/revoke", self.issuer),
            token: key,
            lease_id: lease.lease_id,
        };
        let Pair { username, password } = lease.data;
        let expires = start.saturating_add(lease.lease_duration);
        if lease.lease_duration > self.ttl_secs
            || expires <= unix_now()
            || !token(&username)
            || username.contains(':')
            || !token(&password)
            || username == revoke.token
            || password == revoke.token
        {
            revoke.send(http).await;
            return Err(());
        }
        let value = placement::basic(&username, &password).map_err(|_| ())?;
        request.headers_mut().insert("authorization", value);
        let mut scrubber = Scrubber::issued(patterns);
        scrubber.add_basic(&username, &password);
        scrubber.add(&username);
        scrubber.add(&password);
        scrubber.add(&revoke.lease_id);
        scrubber.add(&revoke.token);
        Ok(Issued::Forward {
            scrubber,
            expires,
            revoke: Some(revoke),
        })
    }
}
