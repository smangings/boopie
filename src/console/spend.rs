//! Opt-in spend limits. Only upstream counters enter the ledger; neither
//! request fields nor a model name are a source of prices or usage.

mod accounting;
mod dispatch;
#[cfg(test)]
mod tests;

use std::num::NonZeroU64;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::config::{self, Service, Source};
use super::{body, preview, proxy};

pub(super) use accounting::{Budget, Shared};
pub(super) use dispatch::Reservation;

// Absent is optional. Explicit null, arrays, duplicate fields and unknown
// keys must not disable enforcement or wind up in a reload diagnostic.
pub(super) fn setting<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    config::object(input)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("invalid spend settings"))
}

fn positive<'de, D: Deserializer<'de>>(input: D) -> Result<Option<NonZeroU64>, D::Error> {
    NonZeroU64::deserialize(input).map(Some)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Limits {
    #[serde(
        default,
        deserialize_with = "positive",
        skip_serializing_if = "Option::is_none"
    )]
    tokens: Option<NonZeroU64>,
    #[serde(
        default,
        deserialize_with = "positive",
        skip_serializing_if = "Option::is_none"
    )]
    cost_micros: Option<NonZeroU64>,
}

impl Limits {
    pub(super) fn empty(self) -> bool {
        self == Self::default()
    }

    pub(super) fn form(tokens: &str, cost: &str) -> Result<Self, &'static str> {
        let parse = |s: &str| {
            (!s.is_empty())
                .then(|| s.parse::<NonZeroU64>())
                .transpose()
                .map_err(|_| "Spend limits must be positive integers.")
        };
        Ok(Self {
            tokens: parse(tokens)?,
            cost_micros: parse(cost)?,
        })
    }

    pub(super) fn tighten(self, defaults: Option<Self>) -> Result<Option<Budget>, &'static str> {
        let mut limits = defaults.unwrap_or_default();
        for (requested, limit) in [
            (self.tokens, &mut limits.tokens),
            (self.cost_micros, &mut limits.cost_micros),
        ] {
            if let Some(value) = requested {
                if limit.is_none_or(|max| value > max) {
                    return Err("Only a lower or equal configured session cap is allowed.");
                }
                *limit = Some(value);
            }
        }
        Ok((!limits.empty()).then(|| Budget::new(limits)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Meter {
    #[serde(
        default,
        deserialize_with = "setting",
        skip_serializing_if = "Option::is_none"
    )]
    shared: Option<Limits>,
    #[serde(default)]
    reset: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    recover: u64,
    #[serde(
        default,
        deserialize_with = "positive",
        skip_serializing_if = "Option::is_none"
    )]
    input_micros_per_million: Option<NonZeroU64>,
    #[serde(
        default,
        deserialize_with = "positive",
        skip_serializing_if = "Option::is_none"
    )]
    output_micros_per_million: Option<NonZeroU64>,
    #[serde(
        default,
        deserialize_with = "positive",
        skip_serializing_if = "Option::is_none"
    )]
    cache_read_micros_per_million: Option<NonZeroU64>,
    #[serde(
        default,
        deserialize_with = "positive",
        skip_serializing_if = "Option::is_none"
    )]
    cache_creation_micros_per_million: Option<NonZeroU64>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Meter {
    pub(super) fn has_shared_cap(self) -> bool {
        self.shared.is_some()
    }

    pub(super) fn validate(
        self,
        service: &Service,
        session: Option<Limits>,
    ) -> Result<(), &'static str> {
        if service
            .credential()
            .is_none_or(|c| matches!(c.source, Source::Mint(_)))
        {
            return Err("requires a file, secret store or OAuth credential");
        }
        if self.shared.is_some_and(Limits::empty)
            || (self.shared.is_none()
                && (session.is_none() || self.reset != 0 || self.recover != 0))
        {
            return Err("set a session or shared cap; reset and recover require a shared cap");
        }
        let cost = [session, self.shared]
            .into_iter()
            .flatten()
            .any(|l| l.cost_micros.is_some());
        if self.input_micros_per_million.is_some() != self.output_micros_per_million.is_some()
            || cost && self.input_micros_per_million.is_none()
        {
            return Err("set both input and output prices for cost caps");
        }
        Ok(())
    }

    fn charge(self, bytes: &[u8]) -> Option<Charge> {
        let json = body::parse_json(bytes)?;
        let usage = json.get("usage")?.as_object()?;
        let pair = |a, b| Some((usage.get(a)?.as_u64()?, usage.get(b)?.as_u64()?));
        // Only the input/output format has additive cache counters. Nested
        // breakdowns describe tokens already included in their parent counts.
        let read = usage.get("cache_read_input_tokens");
        let creation = usage.get("cache_creation_input_tokens");
        let (input, output) = match (
            usage.contains_key("input_tokens") || usage.contains_key("output_tokens"),
            usage.contains_key("prompt_tokens") || usage.contains_key("completion_tokens"),
        ) {
            (true, false) => pair("input_tokens", "output_tokens")?,
            (false, true) if read.is_none() && creation.is_none() => {
                pair("prompt_tokens", "completion_tokens")?
            }
            _ => return None,
        };
        let parts = [
            (input, self.input_micros_per_million),
            (output, self.output_micros_per_million),
            (
                read.map_or(Some(0), Value::as_u64)?,
                self.cache_read_micros_per_million,
            ),
            (
                creation.map_or(Some(0), Value::as_u64)?,
                self.cache_creation_micros_per_million,
            ),
        ];
        let tokens = parts
            .iter()
            .try_fold(0u64, |sum, (n, _)| sum.checked_add(*n))?;
        if usage
            .get("total_tokens")
            .is_some_and(|v| v.as_u64() != Some(tokens))
        {
            return None;
        }
        // One micro per million tokens is one pico per token. Keep the
        // fractional micros across calls, even when prices differ.
        // An unpriced component makes the cost unknown, not the token count.
        let picos = parts
            .into_iter()
            .filter(|(n, _)| *n != 0)
            .try_fold(0u128, |sum, (n, rate)| {
                sum.checked_add(u128::from(n) * u128::from(rate?.get()))
            });
        Some(Charge { tokens, picos })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Charge {
    tokens: u64,
    picos: Option<u128>,
}

impl Charge {
    const ZERO: Self = Self {
        tokens: 0,
        picos: Some(0),
    };
}

pub(super) fn supported(method: &str, query: &str, request: &preview::Body<'_>) -> bool {
    method == "POST"
        && query.is_empty()
        && proxy::json_representation(request.headers)
        && !request.headers.iter().any(|(key, value)| {
            key == "accept" && value.to_ascii_lowercase().contains("text/event-stream")
        })
        && body::parse_json(request.bytes).is_some_and(|v| {
            v.as_object().is_some_and(|fields| {
                fields.iter().all(|(key, value)| {
                    !key.eq_ignore_ascii_case("stream") || value == &Value::Bool(false)
                })
            })
        })
}
