//! Login-gated machine management and connect decisions. No agent token
//! passes through these pages, including the approval response.
use super::*;
use crate::console::connections::Scope;
use crate::console::machines::Usage;
use crate::util::unix_now;

pub(super) async fn list(
    console: Arc<Console>,
    _: input::ListMachinesInput,
    Extension(user): Extension<Approver>,
) -> output::ListMachinesOutput {
    let mut body = String::from(
        "<h1>Machines</h1><p>Pause blocks new sessions. Revoke permanently removes the key and ends all its sessions.</p>\
         <p class=\"muted\">Seen times record successful session issuance only. Older keys may have unknown history. \
         Manage one-time connections under <a href=\"/sessions\">Agent sessions</a>.</p>",
    );
    for m in console.machines() {
        let expired = m.expires <= unix_now();
        let status = if expired {
            "expired"
        } else if m.paused {
            "paused"
        } else {
            "active"
        };
        let seen = match m.usage {
            None => "First seen: unknown · Last seen: unknown".into(),
            Some(Usage::Never) => "Never used".into(),
            Some(Usage::Issued { first, last }) => format!(
                "First seen: {} · Last seen: {}",
                first.map(rfc3339).unwrap_or_else(|| "unknown".into()),
                rfc3339(last)
            ),
        };
        let _ = write!(
            body,
            "<h2>{} ({status})</h2><p>Machine ID: <code>{}</code><br>{seen}</p>\
             <p>Vault {} · {} · up to {} hours · key expires {}</p>",
            esc(&m.name),
            esc(&m.id),
            esc(&m.vault),
            esc(&m.services.join(", ")),
            m.hours,
            rfc3339(m.expires)
        );
        for action in [if m.paused { "resume" } else { "pause" }, "revoke"] {
            if expired && action != "revoke" {
                continue;
            }
            let path = format!("/machines/{}/{action}", m.id);
            let _ = write!(
                body,
                "<form method=\"post\" action=\"{path}\">{}<button>{action}</button></form>",
                csrf_input(&console, &path, &user.email)
            );
        }
    }
    body.push_str(r#"<h2>New machine</h2><form method="post" action="/machines">
<label>Name <input name="name" required maxlength="64"></label>
<label>Maximum session hours <input name="hours" type="number" min="1" max="2160" value="1" required></label>
<label>Key lifetime in days <input name="days" type="number" min="1" max="365" value="90"></label>"#);
    body.push_str(&csrf_input(&console, "/machines", &user.email));
    service_picker(&mut body, &console);
    body.push_str("<button>Create machine</button></form>");
    output::ListMachinesOutput {
        body: Blob::new(page("Machines", &body)),
    }
}

fn scope(pairs: &[(String, String)]) -> Result<Scope, error::BadRequest> {
    let (vault, services) =
        chosen_services(&fields(pairs, "service")).map_err(|e| err_bad_request(&e))?;
    let hours = parse_hours(field(pairs, "hours")).map_err(|e| err_bad_request(&e))?;
    Ok(Scope {
        vault,
        services,
        hours,
    })
}

pub(super) async fn create(
    console: Arc<Console>,
    input: input::CreateMachineInput,
    Extension(user): Extension<Approver>,
) -> Result<output::CreateMachineOutput, error::CreateMachineError> {
    let pairs = form_pairs(&form_text(&user, &input.form)?);
    if !console.take_csrf(field(&pairs, "csrf"), "/machines", &user.email) {
        return Err(err_forbidden("Expired form.").into());
    }
    let scope = scope(&pairs)?;
    let days = match field(&pairs, "days") {
        "" => 90,
        value => value
            .parse()
            .map_err(|_| err_bad_request("days must be 1 to 365"))?,
    };
    let key = console
        .create_machine(
            &user.email,
            field(&pairs, "name"),
            scope.vault,
            scope.services,
            scope.hours,
            days,
        )
        .map_err(fail::<error::CreateMachineError>)?;
    let body = format!(
        "<h1>Machine key</h1><p>Shown once. Save in a private file (0600) on the machine.</p><code>{}</code>",
        esc(&key)
    );
    Ok(output::CreateMachineOutput {
        body: Blob::new(page("Machine key", &body)),
    })
}

pub(super) async fn change(
    console: Arc<Console>,
    input: input::ChangeMachineInput,
    Extension(user): Extension<Approver>,
) -> Result<output::ChangeMachineOutput, error::ChangeMachineError> {
    let form: CsrfForm = parse_form(&user, &input.form)?;
    let path = format!("/machines/{}/{}", input.id, input.action);
    if !valid_id(&input.id) || !console.take_csrf(&form.csrf, &path, &user.email) {
        return Err(err_forbidden("Expired form.").into());
    }
    console
        .change_machine(&user.email, &input.id, &input.action)
        .await
        .map_err(fail::<error::ChangeMachineError>)?;
    let (location, body) = redirect("/machines");
    Ok(output::ChangeMachineOutput { location, body })
}

pub(super) async fn connection(
    console: Arc<Console>,
    input: input::GetConnectionInput,
    Extension(user): Extension<Approver>,
) -> Result<output::GetConnectionOutput, error::GetConnectionError> {
    let code = console
        .connection_code(&input.id)
        .ok_or_else(|| err_not_found("No pending connection."))?;
    let mut body = format!(
        "<h1>Connect an agent</h1><p>Comparison code: <strong>{code}</strong></p><p class=\"warn\">Deny unless you started this connection and see this exact code in your terminal.</p>"
    );
    for action in ["deny", "approve"] {
        let path = format!("/connect/{}/{action}", input.id);
        let _ = write!(
            body,
            "<form method=\"post\" action=\"{path}\">{}",
            csrf_input(&console, &path, &user.email)
        );
        if action == "approve" {
            service_picker(&mut body, &console);
            body.push_str(r#"<label>Hours from approval until session ends <input name="hours" type="number" min="1" max="2160" required></label>"#);
        }
        let _ = write!(body, "<button>{action}</button></form>");
    }
    Ok(output::GetConnectionOutput {
        body: Blob::new(page("Connect", &body)),
    })
}

pub(super) async fn decide(
    console: Arc<Console>,
    input: input::DecideConnectionInput,
    Extension(user): Extension<Approver>,
) -> Result<output::DecideConnectionOutput, error::DecideConnectionError> {
    let pairs = form_pairs(&form_text(&user, &input.form)?);
    let path = format!("/connect/{}/{}", input.id, input.action);
    if !valid_id(&input.id) || !console.take_csrf(field(&pairs, "csrf"), &path, &user.email) {
        return Err(err_forbidden("Expired form.").into());
    }
    let choice = match input.action.as_str() {
        "approve" => Some(scope(&pairs)?),
        "deny" => None,
        _ => return Err(err_bad_request("Unknown decision.").into()),
    };
    console
        .decide_connection(&input.id, &user.email, choice)
        .map_err(fail::<error::DecideConnectionError>)?;
    let (location, body) = redirect("/sessions");
    Ok(output::DecideConnectionOutput { location, body })
}
