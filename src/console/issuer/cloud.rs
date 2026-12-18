//! Signed AssumeRole exchange followed by a separate signature over the
//! final upstream request. Only the temporary session signs the latter.
use std::time::SystemTime;

use aws_credential_types::Credentials;
use aws_sigv4::{
    http_request::{
        self, PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest,
        SigningSettings, UriPathNormalizationMode,
    },
    sign::v4,
};
use serde_json::json;

use super::*;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cloud {
    pub(super) key: Key,
    issuer: String,
    region: String,
    service: String,
    role: String,
    actions: Vec<String>,
    resources: Vec<String>,
    ttl_secs: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Reply {
    assume_role_result: Session,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Session {
    credentials: Temporary,
    assumed_role_user: User,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct User {
    arn: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Temporary {
    access_key_id: Secret,
    secret_access_key: Secret,
    session_token: Secret,
    expiration: String,
}

pub(super) fn bootstrap(key: &str) -> Result<(&str, &str)> {
    let (id, secret) = key.split_once(':').ok_or(())?;
    if !token(id)
        || !id.bytes().all(|b| b.is_ascii_alphanumeric())
        || !token(secret)
        || secret.contains(':')
    {
        return Err(());
    }
    Ok((id, secret))
}

// Authorization is stripped by the proxy. Reject other signing inputs before
// contacting the issuer, including mixed-case and escaped query names.
pub(super) fn unsigned(req: &Request) -> bool {
    !req.headers().keys().any(|k| {
        matches!(k.as_str(), "date" | "authorization")
            || (k.as_str().starts_with("x-amz-") && k != "x-amz-target")
    }) && !req.url().query_pairs().any(|(k, _)| {
        let k = k.to_ascii_lowercase();
        k.starts_with("x-amz-")
            || matches!(
                k.as_str(),
                "awsaccesskeyid"
                    | "signature"
                    | "expires"
                    | "signatureversion"
                    | "signaturemethod"
                    | "securitytoken"
            )
    })
}

fn sign(req: &mut Request, region: &str, service: &str, keys: Credentials) -> Result<Secret> {
    let identity = keys.into();
    let mut settings = SigningSettings::default();
    if service == "s3" {
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
    }
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(SystemTime::now())
        .settings(settings)
        .build()
        .map_err(|_| ())?
        .into();
    let headers = req
        .headers()
        .iter()
        .map(|(k, v)| Ok((k.as_str(), v.to_str().map_err(|_| ())?)))
        .collect::<Result<Vec<_>>>()?;
    let body = match req.body() {
        Some(body) => body.as_bytes().ok_or(())?,
        None => &[],
    };
    let input = SignableRequest::new(
        req.method().as_str(),
        req.url().as_str(),
        headers.into_iter(),
        SignableBody::Bytes(body),
    )
    .map_err(|_| ())?;
    let (instructions, signature) = http_request::sign(input, &params)
        .map_err(|_| ())?
        .into_parts();
    for (name, value) in instructions.headers() {
        let name = http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| ())?;
        req.headers_mut()
            .insert(name, placement::sensitive(value).map_err(|_| ())?);
    }
    Ok(Zeroizing::new(signature))
}

impl Cloud {
    fn role_parts(&self) -> Option<(&str, &str)> {
        let (account, role) = self
            .role
            .strip_prefix("arn:aws:iam::")?
            .split_once(":role/")?;
        if account.len() != 12
            || !account.bytes().all(|b| b.is_ascii_digit())
            || !role.split('/').all(crate::secrets::valid_name)
        {
            return None;
        }
        Some((account, role.rsplit('/').next()?))
    }

    fn policy(&self) -> String {
        json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":self.actions,"Resource":self.resources}]}).to_string()
    }

    pub(super) fn valid(&self) -> bool {
        let label = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        origin(&self.issuer)
            && label(&self.region)
            && label(&self.service)
            && self.role_parts().is_some()
            && (900..=3600).contains(&self.ttl_secs)
            && !self.actions.is_empty()
            && !self.resources.is_empty()
            && self.policy().len() <= 2048
            && self.actions.iter().all(|s| {
                s.split_once(':').is_some_and(|(service, action)| {
                    service == self.service
                        && !action.is_empty()
                        && action.bytes().all(|b| b.is_ascii_alphanumeric())
                })
            })
            && self.resources.iter().all(|r| {
                r.starts_with(&format!("arn:aws:{}:", self.service))
                    && r.splitn(6, ':').nth(5).is_some_and(|id| !id.is_empty())
                    && r.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
            })
    }

    pub(super) async fn issue(
        &self,
        http: &Client,
        request: &mut Request,
        key: &str,
        patterns: bool,
    ) -> Result<Issued> {
        let (id, secret) = bootstrap(key)?;
        let session = crate::util::random_hex(16);
        let form = [
            ("Action", "AssumeRole"),
            ("Version", "2011-06-15"),
            ("RoleArn", &self.role),
            ("RoleSessionName", &session),
            ("DurationSeconds", &self.ttl_secs.to_string()),
            ("Policy", &self.policy()),
        ];
        let mut exchange = http
            .post(&self.issuer)
            .form(&form)
            .build()
            .map_err(|_| ())?;
        let _ = sign(
            &mut exchange,
            &self.region,
            "sts",
            Credentials::new(id, secret, None, None, "bootstrap"),
        )?;
        let reply = http.execute(exchange).await.map_err(|_| ())?;
        let bytes = response(reply, 200).await?;
        let reply: Reply = quick_xml::de::from_reader(bytes.as_slice()).map_err(|_| ())?;
        let (account, role) = self.role_parts().ok_or(())?;
        if reply.assume_role_result.assumed_role_user.arn
            != format!("arn:aws:sts::{account}:assumed-role/{role}/{session}")
        {
            return Err(());
        }
        let temp = reply.assume_role_result.credentials;
        let expires = expires(&temp.expiration, self.ttl_secs, unix_now())?;
        if !token(&temp.access_key_id)
            || !temp
                .access_key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
            || !token(&temp.secret_access_key)
            || !token(&temp.session_token)
            || temp.access_key_id.as_str() == id
            || temp.secret_access_key.as_str() == secret
            || temp.session_token.as_str() == secret
            || temp.access_key_id.as_str() == secret
            || temp.session_token == temp.secret_access_key
            || temp.access_key_id == temp.secret_access_key
        {
            return Err(());
        }
        let mut scrubber = Scrubber::issued(patterns);
        for value in [
            &temp.access_key_id,
            &temp.secret_access_key,
            &temp.session_token,
        ] {
            scrubber.add(value);
        }
        let keys = Credentials::new(
            temp.access_key_id.as_str(),
            temp.secret_access_key.as_str(),
            Some(temp.session_token.to_string()),
            None,
            "session",
        );
        let signature = sign(request, &self.region, &self.service, keys)?;
        scrubber.add(&signature);
        Ok(Issued::Forward {
            scrubber,
            expires,
            revoke: None,
        })
    }
}
