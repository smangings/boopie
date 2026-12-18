//! Puts a credential value on the upstream request.
//!
//! The value ends up in the upstream URL or in one header. OAuth is limited
//! to header and basic placement at config load: redirects and response
//! bodies can echo an upstream URL back to the agent.
//! The approval page, the push and the audit log are built from the client's
//! path and [`client_query`], never from what [`place`] returns.

use std::borrow::Cow;

use base64::Engine as _;
use reqwest::header::HeaderValue;
use zeroize::Zeroizing;

use super::config::Placement;

const MAX_VALUE: usize = 4096;

/// The upstream path and query, and the header to set, with the value in place.
pub(crate) struct Placed {
    pub path: Zeroizing<String>,
    pub query: Zeroizing<String>,
    pub header: Option<(String, HeaderValue)>,
}

/// A value from the secret store, held to the same shape as a credential
/// file: one trailing newline is dropped, and the rest must be 1 to 4096
/// bytes of visible ASCII. The error never includes the value.
pub(crate) fn check_value(mut value: Zeroizing<String>) -> Result<Zeroizing<String>, &'static str> {
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty()
        || value.len() > MAX_VALUE
        || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err("the secret is not 1 to 4096 bytes of visible ASCII");
    }
    Ok(value)
}

/// The query the approver sees and the upstream receives, before the value
/// is added: for a query credential, every client copy of the parameter is
/// dropped, whether or not its name is percent-encoded.
pub(crate) fn client_query<'a>(placement: &Placement, query: &'a str) -> Cow<'a, str> {
    let Placement::Query { param } = placement else {
        return Cow::Borrowed(query);
    };
    if query.is_empty() {
        return Cow::Borrowed(query);
    }
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let name = pair.split_once('=').map_or(*pair, |(name, _)| name);
            decode_component(name) != param.as_bytes()
        })
        .collect();
    Cow::Owned(kept.join("&"))
}

/// `path` and `query` are the client's, already checked by the proxy.
pub(crate) fn place(
    placement: &Placement,
    value: &str,
    path: &str,
    query: &str,
) -> Result<Placed, &'static str> {
    match placement {
        Placement::Header { name, prefix } => {
            let combined = Zeroizing::new(format!("{prefix}{value}"));
            Ok(Placed {
                path: Zeroizing::new(path.to_string()),
                query: Zeroizing::new(query.to_string()),
                header: Some((name.clone(), sensitive(&combined)?)),
            })
        }
        Placement::Query { param } => {
            let mut out = Zeroizing::new(client_query(placement, query).into_owned());
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(param);
            out.push('=');
            encode_into(&mut out, value);
            Ok(Placed {
                path: Zeroizing::new(path.to_string()),
                query: out,
                header: None,
            })
        }
        Placement::PathTemplate { before, after } => {
            let mut out = Zeroizing::new(String::with_capacity(
                before.len() + value.len() * 3 + after.len() + path.len(),
            ));
            out.push_str(before);
            encode_into(&mut out, value);
            out.push_str(after);
            out.push_str(path);
            if out.split('/').any(|seg| seg == "." || seg == "..") {
                return Err("the secret would make a . or .. path segment");
            }
            Ok(Placed {
                path: out,
                query: Zeroizing::new(query.to_string()),
                header: None,
            })
        }
        Placement::Basic { user } => Ok(Placed {
            path: Zeroizing::new(path.to_string()),
            query: Zeroizing::new(query.to_string()),
            header: Some(("authorization".to_string(), basic(user, value)?)),
        }),
        Placement::Issued => Err("issued credentials require their own placement"),
    }
}

pub(super) fn basic(user: &str, password: &str) -> Result<HeaderValue, &'static str> {
    let pair = Zeroizing::new(format!("{user}:{password}"));
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(pair.as_bytes()));
    sensitive(&Zeroizing::new(format!("Basic {}", encoded.as_str())))
}

pub(super) fn sensitive(text: &str) -> Result<HeaderValue, &'static str> {
    let mut value =
        HeaderValue::from_str(text).map_err(|_| "the secret is not a valid header value")?;
    value.set_sensitive(true);
    Ok(value)
}

/// Unreserved characters and `:` stay; every other byte is `%XX`. A value
/// cannot add a path segment, a query parameter, or a fragment.
fn encode_into(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
    }
}

/// A query name as the upstream will read it: `%XX` decoded, `+` a space.
fn decode_component(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(placed: &Placed) -> (&str, &str) {
        let (name, value) = placed.header.as_ref().expect("header");
        (name.as_str(), value.to_str().expect("ascii"))
    }

    #[test]
    fn header_is_the_prefix_and_the_value_and_is_sensitive() {
        let placement = Placement::Header {
            name: "authorization".into(),
            prefix: "Bearer ".into(),
        };
        let placed = place(&placement, "tok", "/v1/items", "q=1").expect("placed");
        assert_eq!(header(&placed), ("authorization", "Bearer tok"));
        assert!(placed.header.as_ref().expect("header").1.is_sensitive());
        assert_eq!(placed.path.as_str(), "/v1/items");
        assert_eq!(placed.query.as_str(), "q=1");
    }

    #[test]
    fn query_replaces_every_client_copy_and_encodes_the_value() {
        let placement = Placement::Query {
            param: "api_key".into(),
        };
        let placed = place(&placement, "a+b/c&d=e", "/v1", "").expect("placed");
        assert_eq!(placed.query.as_str(), "api_key=a%2Bb%2Fc%26d%3De");
        assert!(placed.header.is_none());

        let placed = place(
            &placement,
            "tok",
            "/v1",
            "q=1&api_key=mine&api%5Fkey=also&api_key&b=2",
        )
        .expect("placed");
        assert_eq!(placed.query.as_str(), "q=1&b=2&api_key=tok");
        assert_eq!(client_query(&placement, "q=1&api_key=mine").as_ref(), "q=1");
        assert_eq!(
            client_query(&placement, "api_keyx=1").as_ref(),
            "api_keyx=1"
        );
        let header = Placement::Header {
            name: "x-api-key".into(),
            prefix: String::new(),
        };
        assert_eq!(
            client_query(&header, "api_key=mine").as_ref(),
            "api_key=mine"
        );
    }

    #[test]
    fn path_template_goes_before_the_request_path() {
        let placement = Placement::PathTemplate {
            before: "/bot".into(),
            after: String::new(),
        };
        let placed = place(&placement, "123:abc", "/getMe", "x=1").expect("placed");
        assert_eq!(placed.path.as_str(), "/bot123:abc/getMe");
        assert_eq!(placed.query.as_str(), "x=1");
        assert!(placed.header.is_none());

        let placed = place(&placement, "a/b?c#d", "/", "").expect("placed");
        assert_eq!(placed.path.as_str(), "/bota%2Fb%3Fc%23d/");

        let own_segment = Placement::PathTemplate {
            before: "/keys/".into(),
            after: "/v1".into(),
        };
        let placed = place(&own_segment, "k", "/items", "").expect("placed");
        assert_eq!(placed.path.as_str(), "/keys/k/v1/items");
        assert!(place(&own_segment, "..", "/items", "").is_err());
        assert!(place(&own_segment, ".", "/items", "").is_err());
    }

    #[test]
    fn basic_uses_the_configured_user_and_the_value_as_password() {
        let placement = Placement::Basic { user: "api".into() };
        let placed = place(&placement, "s3cret", "/v1", "").expect("placed");
        // base64("api:s3cret")
        assert_eq!(header(&placed), ("authorization", "Basic YXBpOnMzY3JldA=="));
        assert!(placed.header.as_ref().expect("header").1.is_sensitive());
    }

    #[test]
    fn store_values_are_held_to_the_file_rules() {
        let ok = check_value(Zeroizing::new("tok\r\n".into())).expect("value");
        assert_eq!(ok.as_str(), "tok");
        assert!(check_value(Zeroizing::new(String::new())).is_err());
        assert!(check_value(Zeroizing::new("\n".into())).is_err());
        assert!(check_value(Zeroizing::new("two\nlines".into())).is_err());
        assert!(check_value(Zeroizing::new("caf\u{e9}".into())).is_err());
        assert!(check_value(Zeroizing::new("a".repeat(4097))).is_err());
        let err = check_value(Zeroizing::new("leak-me\u{7}".into())).expect_err("bell");
        assert!(!err.contains("leak-me"));
    }
}
