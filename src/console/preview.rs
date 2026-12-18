//! Lossy display only. Never feed the preview back to policy or forwarding.

use apollo_parser::{Parser, cst::Definition};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

const MAX_BYTES: usize = 16 * 1024;
const MAX_DEPTH: usize = 8;
const MAX_ITEMS: usize = 128;
const HIDDEN: &str = "[redacted]";

pub(super) struct Body<'a> {
    pub bytes: &'a [u8],
    pub headers: &'a [(String, String)],
}

impl Body<'_> {
    pub fn preview(&self) -> Option<String> {
        if self.bytes.is_empty() || self.bytes.len() > MAX_BYTES || !json_headers(self.headers) {
            return None;
        }
        let mut parser = serde_json::Deserializer::from_slice(self.bytes);
        let mut remaining = MAX_ITEMS;
        let value = Limited {
            depth: 0,
            remaining: &mut remaining,
        }
        .deserialize(&mut parser)
        .ok()?;
        parser.end().ok()?;
        if !value.is_object() && !value.is_array() {
            return None;
        }
        let mut text = String::new();
        if let Some(name) = operation(&value) {
            text.push_str(&format!("GraphQL operation: {name}; "));
        }
        text.push_str("JSON (masked): ");
        text.push_str(&mask(&value).to_string());
        Some(shorten(&text, 800))
    }
}

pub(super) fn shorten(text: &str, limit: usize) -> String {
    const MARK: &str = "… [truncated]";
    if text.len() <= limit {
        return text.to_owned();
    }
    let end = text.floor_char_boundary(limit - MARK.len());
    format!("{}{MARK}", &text[..end])
}

// Header names are normalized by the proxy. Don't sniff non-JSON media types,
// content codings or ambiguous declarations, even if their bytes parse.
fn json_headers(headers: &[(String, String)]) -> bool {
    let mut found = false;
    for (key, value) in headers {
        match key.as_str() {
            "content-encoding" if !value.eq_ignore_ascii_case("identity") => return false,
            "content-type" => {
                let lower = value.to_ascii_lowercase();
                let mut parts = lower.split(';').map(str::trim);
                let Some(subtype) = parts.next().and_then(|s| s.strip_prefix("application/"))
                else {
                    return false;
                };
                if found
                    || !(subtype == "json" || subtype.ends_with("+json"))
                    || !subtype
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
                    || !matches!(
                        parts.next(),
                        None | Some("charset=utf-8" | "charset=\"utf-8\"")
                    )
                    || parts.next().is_some()
                {
                    return false;
                }
                found = true;
            }
            _ => {}
        }
    }
    found
}

// Only the caller's explicit selector, corroborated by a unique operation in
// the document. A comment, string literal or fragment is not a declaration.
fn operation(value: &Value) -> Option<&str> {
    let name = value.get("operationName")?.as_str()?;
    let query = value.get("query")?.as_str()?;
    if name.is_empty() || name.len() > 31 || !name.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if [
        "secret",
        "token",
        "password",
        "credential",
        "apikey",
        "bearer",
        "privatekey",
    ]
    .iter()
    .any(|part| lower.contains(part))
    {
        return None;
    }
    let tree = Parser::new(query)
        .recursion_limit(24)
        .token_limit(512)
        .parse();
    if tree.errors().next().is_some() {
        return None;
    }
    let mut names = std::collections::HashSet::new();
    for definition in tree.document().definitions() {
        match definition {
            Definition::OperationDefinition(op) => {
                if !names.insert(op.name()?.text().to_string()) {
                    return None;
                }
            }
            Definition::FragmentDefinition(_) => {}
            _ => return None,
        }
    }
    names.contains(name).then_some(name)
}

// Both keys and values can carry credentials. Only copy a fixed vocabulary
// and small typed settings. Unknown keys collapse to a single omission; do
// not descend into unknown, sensitive, or GraphQL query/variable subtrees.
fn mask(value: &Value) -> Value {
    const ACTIONS: &[&str] = &[
        "create", "read", "update", "delete", "list", "deploy", "merge", "open", "closed", "GET",
        "POST", "PUT", "PATCH", "DELETE",
    ];
    match value {
        Value::Array(items) => Value::Array(items.iter().map(mask).collect()),
        Value::Object(fields) => {
            let mut out = Map::new();
            for (key, value) in fields {
                let shown = match key.as_str() {
                    "input" | "items" | "data" | "options" | "filters" | "params" | "metadata" => {
                        mask(value)
                    }
                    "enabled" | "force" | "dryRun" | "dry_run" | "draft" | "active"
                        if value.is_boolean() =>
                    {
                        value.clone()
                    }
                    "limit" | "offset" | "page" | "count" | "size" | "quantity"
                        if value.as_u64().is_some_and(|n| n <= 9999) =>
                    {
                        value.clone()
                    }
                    "action" | "method" | "state" | "status" | "mode" | "type"
                        if value.as_str().is_some_and(|s| ACTIONS.contains(&s)) =>
                    {
                        value.clone()
                    }
                    "name" | "title" | "id" | "message" | "query" | "operationName"
                    | "variables" | "password" | "secret" | "token" | "authorization" => {
                        Value::from(HIDDEN)
                    }
                    _ => {
                        out.insert(HIDDEN.into(), Value::from(HIDDEN));
                        continue;
                    }
                };
                out.insert(key.clone(), shown);
            }
            Value::Object(out)
        }
        _ => Value::from(HIDDEN),
    }
}

// serde_json::Value alone would silently pick the last duplicate key. Bound
// the entire decode, including subtrees we won't display, and reject duplicates
// after unescaping, rather than trying to interpret a prefix of a request.
struct Limited<'a> {
    depth: usize,
    remaining: &'a mut usize,
}

impl Limited<'_> {
    fn child(&mut self) -> Limited<'_> {
        Limited {
            depth: self.depth + 1,
            remaining: self.remaining,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Limited<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Value, D::Error> {
        if self.depth > MAX_DEPTH || *self.remaining == 0 {
            return Err(Error::custom("preview limit"));
        }
        *self.remaining -= 1;
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Limited<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bounded JSON")
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if fields.contains_key(&key) {
                return Err(Error::custom("duplicate key"));
            }
            fields.insert(key, map.next_value_seed(self.child())?);
        }
        Ok(Value::Object(fields))
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(value) = seq.next_element_seed(self.child())? {
            items.push(value);
        }
        Ok(Value::Array(items))
    }
    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn show(json: &str) -> Option<String> {
        Body {
            bytes: json.as_bytes(),
            headers: &[(
                "content-type".into(),
                "Application/Json; charset=UTF-8".into(),
            )],
        }
        .preview()
    }

    #[test]
    fn mask_before_shortening_including_keys_subtrees_and_array_members() {
        let opaque = "A1b2".repeat(16);
        let body = json!({
            "action": "delete", "items": [{"count": 3, "enabled": false}, "canary", 123456, null],
            "password": {"action":"deploy"}, "title":"<script>canary</script>",
            "unknown": {"page": 77}, "variables": {"force":true},
            (opaque.clone()): opaque, "name":"\u{202e}canary", "message": "canary".repeat(300)
        });
        let text = show(&body.to_string()).expect("masked");
        for value in ["delete", "\"count\":3", "\"enabled\":false", HIDDEN] {
            assert!(text.contains(value));
        }
        for secret in [
            "123456", "deploy", "77", "force", &opaque, "canary", "<", "\u{202e}",
        ] {
            assert!(!text.contains(secret));
        }
        let long = json!(vec![json!({"action":"delete", "name":"canary"}); 40]);
        let page = show(&long.to_string()).expect("masked");
        let push = shorten(&page, 200);
        for (text, limit) in [(page, 800), (push, 200), (shorten(&"é".repeat(50), 31), 31)] {
            assert!(text.len() <= limit && text.ends_with("[truncated]"));
            assert!(!text.contains("canary"));
        }
    }

    #[test]
    fn graphql_names_need_an_unambiguous_declaration_not_a_literal_or_comment() {
        let good = r#"{"operationName":"List\u0049tems","query":"query ListItems { items(filter: \"canary\") { id } }","variables":{"action":"delete"}}"#;
        let text = show(good).expect("json");
        assert!(text.contains("GraphQL operation: ListItems"));
        for secret in ["canary", "filter", "delete"] {
            assert!(!text.contains(secret));
        }
        for query in [
            "# query ListItems\nmutation Delete { delete }",
            "query Other { items(text: \"query ListItems\") }",
            "query ListItems { a } query ListItems { b }",
            "fragment ListItems on Item { a }",
            "query ListItems {",
            "{ items }",
        ] {
            let body = json!({"operationName":"ListItems", "query":query});
            assert!(
                !show(&body.to_string())
                    .expect("masked")
                    .contains("ListItems")
            );
        }
        for name in [
            "<b>canary",
            "Hidden\u{2066}",
            "A1b2",
            "BearerCanary",
            &"a".repeat(64),
        ] {
            let body = json!({"operationName":name,"query":format!("query {name} {{ items }}")});
            assert!(!show(&body.to_string()).expect("masked").contains(name));
        }
    }

    #[test]
    fn no_prefix_or_diagnostics_for_invalid_ambiguous_or_over_budget_input() {
        for raw in [
            "",
            "1",
            "{",
            "{} canary",
            r#"{"query":1,"\u0071uery":2}"#,
            &format!("{}{}", "[".repeat(10), "]".repeat(10)),
            &json!(vec![1; MAX_ITEMS]).to_string(),
            &json!({"name":"x".repeat(MAX_BYTES)}).to_string(),
        ] {
            assert!(show(raw).is_none());
        }
        let json = ("content-type".into(), "application/problem+json".into());
        let body = |headers: &[(String, String)]| {
            Body {
                bytes: b"{}",
                headers,
            }
            .preview()
        };
        assert!(body(std::slice::from_ref(&json)).is_some());
        assert!(body(&[]).is_none());
        assert!(body(&[json.clone(), json.clone()]).is_none());
        assert!(body(&[json, ("content-encoding".into(), "gzip".into())]).is_none());
        for mime in [
            "text/plain",
            "application/json; charset=utf-16",
            "application/json, text/plain",
        ] {
            assert!(body(&[("content-type".into(), mime.into())]).is_none());
        }
    }
}
