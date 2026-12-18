//! A decision is not an upstream response. In particular an approval still
//! has to pass policy again, so only proxy_forward counts as allowed.
use super::*;
use crate::console::{redact_url_text, scrub};
use boopie_console_server::server::request::FromParts;
use std::collections::{HashMap, HashSet};
use time::{PrimitiveDateTime, macros::format_description};

const LIMIT: usize = 100;
const OUTCOMES: &[(&str, &str)] = &[
    ("allowed", "Allowed"),
    ("blocked", "Blocked"),
    ("held", "Held for approval"),
    ("rate_limited", "Rate limited"),
];

// Smithy ignores unknown parameters and takes the first scalar value. Don't
// silently broaden a search because a filter was misspelled or repeated.
pub(super) struct ParameterCount(usize);

impl<P> FromParts<P> for ParameterCount {
    type Rejection = Infallible;

    fn from_parts(parts: &mut http::request::Parts) -> Result<Self, Infallible> {
        let query = parts.uri.query().unwrap_or_default();
        Ok(Self(if query.is_empty() {
            0
        } else {
            query.split('&').count()
        }))
    }
}

pub(super) async fn show(
    console: Arc<Console>,
    input: input::GetActivityInput,
    Extension(approver): Extension<Approver>,
    ParameterCount(count): ParameterCount,
) -> Result<output::GetActivityOutput, error::GetActivityError> {
    let filters =
        Filters::parse(input, count).map_err(|_| err_bad_request("Invalid activity filters."))?;
    // Authorize before filtering or counting: even the overflow indication
    // and the reflected form values must concern visible decisions only.
    let (config, access) = {
        let inner = crate::console::lock(&console.inner);
        let access = Access {
            vaults: inner
                .config
                .vaults
                .iter()
                .filter(|v| v.approvers.allows(&approver.email, false))
                .map(|v| v.name.clone())
                .collect(),
            sessions: inner
                .sessions
                .list()
                .iter()
                .map(|s| (s.id.clone(), s.vault.clone()))
                .collect(),
        };
        (Arc::clone(&inner.config), access)
    };
    let search = filters.clone();
    let history = console
        .audit
        .recent(LIMIT, move |line| search.select(line, &access))
        .await
        .map_err(|_| err_internal("Activity is unavailable. Try again later."))?;
    // A reload may have revoked the reader during the blocking scan.
    if !Arc::ptr_eq(&config, &console.config()) {
        return Err(err_internal("Activity is unavailable. Try again later.").into());
    }
    let mut body = filters.form(history.rows.first());
    if history.incomplete {
        body.push_str(
            "<p class=\"warn\">History is incomplete. Some records could not be read.</p>",
        );
    }
    if history.more {
        let _ = write!(
            body,
            "<p>Showing the newest {LIMIT} matches. Narrow the filters to see older decisions.</p>"
        );
    }
    if history.rows.is_empty() {
        body.push_str("<p>No matching decisions in the available history.</p>");
        if filters.session.is_some() || filters.service.is_some() {
            body.push_str("<p>Session and service fields were cleared. Re-enter them to keep those filters.</p>");
        }
    } else {
        body.push_str("<table><tr><th>Time (UTC)</th><th>Outcome</th><th>Session ID</th><th>Service</th></tr>");
        for row in history.rows {
            let _ = write!(
                body,
                "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                rfc3339(row.unix),
                row.label,
                esc(row.session.as_deref().unwrap_or("not recorded")),
                esc(row.service.as_deref().unwrap_or("not recorded"))
            );
        }
        body.push_str("</table>");
    }
    Ok(output::GetActivityOutput {
        body: Blob::new(page("Activity", &body)),
    })
}

// Never deserialize a URL, identity, message, or raw timestamp for display.
#[derive(Deserialize)]
struct Record {
    unix: u64,
    event: String,
    vault: Option<String>,
    session: Option<String>,
    service: Option<String>,
}

struct Access {
    vaults: HashSet<String>,
    sessions: HashMap<String, String>,
}

impl Access {
    fn allows(&self, record: &Record) -> bool {
        // A service name can occur in multiple vaults. For legacy records
        // use only a retained session, never a service or host heuristic.
        let session_vault = record.session.as_ref().and_then(|id| self.sessions.get(id));
        match (record.vault.as_ref(), session_vault) {
            (Some(a), Some(b)) if a != b => false,
            (Some(vault), _) | (_, Some(vault)) => self.vaults.contains(vault),
            (None, None) => false,
        }
    }
}

struct Row {
    unix: u64,
    label: &'static str,
    session: Option<String>,
    service: Option<String>,
}

#[derive(Clone)]
struct Filters {
    session: Option<String>,
    service: Option<String>,
    outcome: Option<String>,
    since: Option<u64>,
    until: Option<u64>,
}

fn safe_service(name: &str) -> bool {
    valid_name(name) && redact_url_text(name) == name && !scrub::contains_token(name)
}

fn boundary(value: Option<&str>) -> Result<Option<u64>, ()> {
    let Some(value) = value.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let format = format_description!("[year]-[month]-[day]T[hour]:[minute][optional [:[second]]]");
    let date = PrimitiveDateTime::parse(value, format).map_err(|_| ())?;
    Ok(Some(
        date.assume_utc()
            .unix_timestamp()
            .try_into()
            .map_err(|_| ())?,
    ))
}

impl Filters {
    fn parse(input: input::GetActivityInput, count: usize) -> Result<Self, ()> {
        let supplied = [
            input.session(),
            input.service(),
            input.outcome(),
            input.since(),
            input.until(),
        ];
        if supplied.iter().flatten().count() != count {
            return Err(());
        }
        let since = boundary(input.since())?;
        let until = boundary(input.until())?;
        let session = input.session.filter(|s| !s.is_empty());
        let service = input.service.filter(|s| !s.is_empty());
        let outcome = input.outcome.filter(|s| !s.is_empty());
        if session.as_ref().is_some_and(|s| !valid_id(s))
            || service.as_ref().is_some_and(|s| !safe_service(s))
            || outcome
                .as_ref()
                .is_some_and(|s| !OUTCOMES.iter().any(|(key, _)| key == s))
            || since.zip(until).is_some_and(|(a, b)| a >= b)
        {
            return Err(());
        }
        Ok(Self {
            session,
            service,
            outcome,
            since,
            until,
        })
    }

    fn select(&self, line: &[u8], access: &Access) -> Result<Option<Row>, ()> {
        let record: Record = serde_json::from_slice(line).map_err(|_| ())?;
        let (key, label) = match record.event.as_str() {
            "proxy_forward" => ("allowed", "Allowed"),
            "proxy_deny" | "deny" => ("blocked", "Blocked"),
            "approval_timeout" => ("blocked", "Blocked (timed out)"),
            "approval_request" => ("held", "Held for approval"),
            "proxy_rate_limited" => ("rate_limited", "Rate limited"),
            _ => return Ok(None),
        };
        if !access.allows(&record) {
            return Ok(None);
        }
        let unix = record.unix;
        if unix > 253_402_300_799 {
            // Last second of year 9999.
            return Err(());
        }
        if self.since.is_some_and(|start| unix < start)
            || self.until.is_some_and(|end| unix >= end)
            || self.outcome.as_ref().is_some_and(|s| s != key)
            || (self.session.is_some() && self.session != record.session)
            || (self.service.is_some() && self.service != record.service)
        {
            return Ok(None);
        }
        Ok(Some(Row {
            unix,
            label,
            session: record.session.filter(|s| valid_id(s)),
            service: record.service.filter(|s| safe_service(s)),
        }))
    }

    fn form(&self, first: Option<&Row>) -> String {
        // Use only identifiers from a matching record, not arbitrary query text.
        let session = self
            .session
            .as_ref()
            .and(first)
            .and_then(|r| r.session.as_deref());
        let service = self
            .service
            .as_ref()
            .and(first)
            .and_then(|r| r.service.as_deref());
        let mut body = format!(
            "<h1>Activity</h1>\
            <p>Recorded proxy decisions, newest first. A hold and its later decision appear separately. \
            Allowed does not mean the upstream succeeded. Repeated refusals may be omitted.</p>\
            <form method=\"get\" action=\"/activity\" autocomplete=\"off\">\
            <p class=\"muted\">Filters appear in the URL. Use a session ID, never a token.</p>\
            <label>Session ID <input name=\"session\" maxlength=\"32\" value=\"{}\"></label>\
            <label>Service <input name=\"service\" maxlength=\"64\" value=\"{}\"></label>\
            <label>Outcome <select name=\"outcome\"><option value=\"\">All outcomes</option>",
            esc(session.unwrap_or_default()),
            esc(service.unwrap_or_default())
        );
        for &(key, label) in OUTCOMES {
            let selected = if self.outcome.as_deref() == Some(key) {
                " selected"
            } else {
                ""
            };
            let _ = write!(body, "<option value=\"{key}\"{selected}>{label}</option>");
        }
        body.push_str("</select></label>");
        for (key, label, value) in [
            ("since", "From", self.since),
            ("until", "Before", self.until),
        ] {
            let date = value
                .map(|t| rfc3339(t).trim_end_matches('Z').to_owned())
                .unwrap_or_default();
            let _ = write!(
                body,
                "<label>{label} (UTC) <input type=\"datetime-local\" step=\"1\" name=\"{key}\" value=\"{date}\"></label>"
            );
        }
        body.push_str("<button type=\"submit\">Filter</button> <a href=\"/activity\">Clear filters</a></form>");
        body
    }
}
