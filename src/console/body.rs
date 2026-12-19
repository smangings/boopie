//! Bounded, request-local inspection. Neither the parsed tree nor parser errors
//! leave this module. Only decisions about configured rules survive a hold.

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;

use apollo_parser::{Parser, cst::Definition};
use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use super::config::{Action, JsonEquals, Placement, Rule, RuleScope};

const MAX_BYTES: usize = 256 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_VALUES: usize = 8192;

fn safe_integer(value: &Value) -> bool {
    value.as_i64().is_some_and(|n| n.unsigned_abs() < (1 << 53))
}

impl JsonEquals {
    pub(super) fn valid(&self) -> bool {
        let p = &self.pointer;
        p.starts_with('/')
            && p.len() <= 256
            && p.matches('/').count() <= MAX_DEPTH
            && p.split('~').skip(1).all(|s| s.starts_with(['0', '1']))
            && (self.value.is_boolean()
                || safe_integer(&self.value)
                || self
                    .value
                    .as_str()
                    .is_some_and(|s| (1..=1024).contains(&s.len())))
    }

    fn matches(&self, json: &Value) -> Option<bool> {
        let actual = json.pointer(&self.pointer)?;
        let comparable = (self.value.is_boolean() && actual.is_boolean())
            || (self.value.is_string() && actual.is_string())
            || (safe_integer(&self.value) && safe_integer(actual));
        comparable.then(|| actual == &self.value)
    }
}

pub(super) fn valid_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i != 0 && b.is_ascii_digit()))
}

pub(super) struct Input<'a> {
    pub bytes: &'a [u8],
    pub json: bool,
    pub has_query: bool,
}

/// Key by the complete rule and scope, not just its name. A reload that
/// introduces a new candidate cannot reuse a result for a different test,
/// action or counter. No caller-supplied key, field or operation is retained.
#[derive(Default)]
pub(super) struct Evidence {
    answers: HashMap<RuleScope, HashMap<Rule, bool>>,
    /// Trusted operation, never inferred from a proxy path or client header.
    pub(super) mcp: Option<super::proxy::mcp::Operation>,
}

impl Evidence {
    pub(super) fn inspect<'a>(
        rules: impl Iterator<Item = (RuleScope, &'a Rule)>,
        input: Input<'_>,
    ) -> Self {
        let mut rules = rules.peekable();
        if rules.peek().is_none() || !input.json || input.bytes.len() > MAX_BYTES {
            return Self::default();
        }
        let Some(json) = parse_json(input.bytes) else {
            return Self::default();
        };
        let operation = std::cell::LazyCell::new(|| operation(&json, input.has_query));
        let mut answers = Self::default();
        for (scope, rule) in rules {
            let named = match &rule.graphql_operation {
                Some(expected) => {
                    let Some(name) = operation.as_ref() else {
                        continue;
                    };
                    name == expected
                }
                None => true,
            };
            let equal = match &rule.json_equals {
                Some(test) => match test.matches(&json) {
                    Some(hit) => hit,
                    None if rule.action == Action::Allow => false,
                    None => continue,
                },
                None => true,
            };
            answers
                .answers
                .entry(scope)
                .or_default()
                .insert(rule.clone(), named && equal);
        }
        answers
    }

    pub(super) fn matches(
        &self,
        scope: RuleScope,
        rule: &Rule,
        placement: &Placement,
    ) -> Option<bool> {
        // Injection must not change how the upstream interprets the bytes.
        match placement {
            Placement::Header { name, .. }
                if matches!(
                    name.as_str(),
                    "content-encoding" | "content-type" | "content-transfer-encoding"
                ) =>
            {
                return None;
            }
            Placement::Query { param }
                if rule.graphql_operation.is_some()
                    && ["query", "operationName", "variables", "extensions"]
                        .iter()
                        .any(|p| param.eq_ignore_ascii_case(p)) =>
            {
                return None;
            }
            _ => {}
        }
        self.answers.get(&scope)?.get(rule).copied()
    }
}

/// Only the ordinary JSON envelope. Refuse alternate selectors, including
/// persisted queries, and parse the document even if operationName is set.
fn operation(json: &Value, has_query: bool) -> Option<String> {
    use Definition::{FragmentDefinition, OperationDefinition};
    let fields = json.as_object()?;
    if has_query
        || fields
            .keys()
            .any(|k| !matches!(k.as_str(), "query" | "operationName" | "variables"))
        || fields
            .get("variables")
            .is_some_and(|v| !v.is_null() && !v.is_object())
    {
        return None;
    }
    let query = fields.get("query")?.as_str()?;
    if query.len() > 32 * 1024 {
        return None;
    }
    let tree = Parser::new(query)
        .recursion_limit(MAX_DEPTH)
        .token_limit(4096)
        .parse();
    if tree.errors().next().is_some() {
        return None;
    }
    let mut name = None;
    for definition in tree.document().definitions() {
        match definition {
            OperationDefinition(op) if name.is_none() => name = Some(op.name()?.text().to_string()),
            FragmentDefinition(_) => {}
            _ => return None,
        }
    }
    let name = name?;
    if !valid_name(&name)
        || fields
            .get("operationName")
            .is_some_and(|v| v.as_str() != Some(&name))
    {
        return None;
    }
    Some(name)
}

pub(super) fn parse_json(bytes: &[u8]) -> Option<Value> {
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let mut left = MAX_VALUES;
    let root = Node {
        depth: 0,
        left: &mut left,
    }
    .deserialize(&mut parser)
    .ok()?;
    parser.end().ok()?;
    Some(root)
}

// A plain Value would silently keep the last occurrence of each key. Check
// decoded keys at every level and charge the tree as it is being built.
struct Node<'a> {
    depth: usize,
    left: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<Value, D::Error> {
        if *self.left == 0 || self.depth > MAX_DEPTH {
            return Err(D::Error::custom("body limit"));
        }
        *self.left -= 1;
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Node {
            depth: self.depth + 1,
            left: self.left,
        })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = serde_json::Map::new();
        let mut names = std::collections::HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            // Reject ambiguous objects even on case-insensitive upstreams.
            if !names.insert(key.to_ascii_lowercase()) {
                return Err(A::Error::custom("duplicate key"));
            }
            fields.insert(
                key,
                map.next_value_seed(Node {
                    depth: self.depth + 1,
                    left: self.left,
                })?,
            );
        }
        Ok(Value::Object(fields))
    }
}
