use super::*;
use crate::admin_api::{SecretAction, SecretChange};
use zeroize::Zeroizing;

fn label(scope: &str) -> &str {
    if scope.is_empty() { "(default)" } else { scope }
}

pub(super) fn render(body: &mut String, console: &Console, email: &str) {
    if let Some(s) = console.secret_vote_for(email) {
        let csrf = csrf_input(console, &format!("secret-decision:{}", s.id), email);
        let _ = write!(
            body,
            r#"<section><h2>Review secret change</h2>
<p>{:?} <code>{}</code> in <code>{}</code>, requested by {}. Verify independently; no value is shown.</p>
<form method="post" action="/secret-changes/{}/decision">{csrf}
<button name="decision" value="approve">Approve once</button>
<button name="decision" value="deny">Deny</button></form></section>"#,
            s.action,
            esc(&s.name),
            esc(label(&s.scope)),
            esc(&s.actor),
            s.id
        );
    }
    for (scope, ages) in console.writable_scopes(email) {
        let write = csrf_input(console, &format!("secret-write:{scope}"), email);
        let delete = csrf_input(console, &format!("secret-delete:{scope}"), email);
        let _ = write!(
            body,
            r#"<section><h2>Manage secrets: {}</h2>
<p>Days since the last confirmed set or rotation through boopie. External changes are not tracked.</p>
<table><thead><tr><th>Name</th><th>Age (days)</th><th>Limit (days)</th><th>Rotation</th></tr></thead><tbody>"#,
            esc(label(scope))
        );
        for age in ages {
            let status = match (age.days, age.limit) {
                (None, _) => "Unknown",
                (Some(_), None) => "No limit",
                (Some(days), Some(limit)) if days >= u64::from(limit) => "Overdue",
                _ => "Not due",
            };
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{status}</td></tr>",
                esc(age.name),
                age.days.map_or_else(|| "—".into(), |d| d.to_string()),
                age.limit.map_or_else(|| "—".into(), |d| d.to_string()),
            );
        }
        let _ = write!(
            body,
            r#"</tbody></table>
<p>Write only. Set creates a new name. Rotate replaces an existing value. Keep this page open while awaiting approval.</p>
<form method="post" action="/secret-changes" autocomplete="off">{write}
<input type="hidden" name="scope" value="{alias}">
<label>Name <input name="name" required maxlength="64"></label>
<label>New value <input type="password" name="value" required autocomplete="new-password"></label>
<button name="action" value="set">Set</button><button name="action" value="rotate">Rotate</button></form>
<form method="post" action="/secret-changes" autocomplete="off">{delete}
<input type="hidden" name="scope" value="{alias}">
<label>Name <input name="name" required maxlength="64"></label>
<label><input type="checkbox" required name="confirm" value="delete"> Confirm deletion</label>
<button class="warn" name="action" value="delete">Delete</button></form></section>"#,
            alias = esc(scope)
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    csrf: String,
    action: SecretAction,
    scope: String,
    name: String,
    #[serde(default)]
    value: Zeroizing<String>,
    confirm: Option<String>,
}

pub(super) async fn change(
    console: Arc<Console>,
    input: input::ChangeSecretInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::ChangeSecretOutput, error::ChangeSecretError> {
    let actor = gate::voter_key(&approver.email).ok_or_else(|| {
        // Do not let a gate header impersonate a local UID in the audit log.
        console.audit_secret_refusal("[invalid gate identity]", None, "unauthorized");
        err_forbidden("Not an operator.")
    })?;
    let invalid_form = || {
        console.audit_secret_refusal(&actor, None, "invalid_form");
        err_bad_request("Invalid secret form.")
    };
    let form: Form = {
        let encoded = Zeroizing::new(input.form.into_inner());
        // serde_urlencoded silently replaces invalid UTF-8. A changed byte
        // would make the stored credential different from the one submitted.
        let decoded =
            Zeroizing::new(percent_encoding::percent_decode(&encoded).collect::<Vec<_>>());
        if !approver.form_content_type || std::str::from_utf8(&decoded).is_err() {
            return Err(invalid_form().into());
        }
        serde_urlencoded::from_bytes(&encoded).map_err(|_| invalid_form())?
    };
    let binding = match form.action {
        SecretAction::Delete if form.confirm.as_deref() == Some("delete") => {
            format!("secret-delete:{}", form.scope)
        }
        SecretAction::Set | SecretAction::Rotate if form.confirm.is_none() => {
            format!("secret-write:{}", form.scope)
        }
        _ => {
            console.audit_secret_refusal(&actor, Some(form.action), "confirmation");
            return Err(err_bad_request("Invalid or unconfirmed operation.").into());
        }
    };
    if !console.take_csrf(&form.csrf, &binding, &approver.email) {
        console.audit_secret_refusal(&actor, Some(form.action), "csrf");
        return Err(err_forbidden("Reload the overview.").into());
    }
    let change = SecretChange {
        action: form.action,
        scope: (!form.scope.is_empty()).then_some(form.scope),
        name: form.name,
        value: form.value,
    };
    console
        .change_secret(change, &actor)
        .await
        .map_err(fail::<error::ChangeSecretError>)?;
    let (location, body) = redirect("/");
    Ok(output::ChangeSecretOutput { location, body })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    csrf: String,
    decision: String,
}

pub(super) async fn decide(
    console: Arc<Console>,
    input: input::DecideSecretChangeInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::DecideSecretChangeOutput, error::DecideSecretChangeError> {
    let form: Decision = parse_form(&approver, &input.form)?;
    let approve = match form.decision.as_str() {
        "approve" => true,
        "deny" => false,
        _ => return Err(err_bad_request("Invalid decision.").into()),
    };
    if !valid_id(&input.id)
        || !console.take_csrf(
            &form.csrf,
            &format!("secret-decision:{}", input.id),
            &approver.email,
        )
    {
        return Err(err_forbidden("Reload the overview.").into());
    }
    console
        .decide_secret(&input.id, &approver.email, approve)
        .map_err(fail::<error::DecideSecretChangeError>)?;
    let (location, body) = redirect("/");
    Ok(output::DecideSecretChangeOutput { location, body })
}
