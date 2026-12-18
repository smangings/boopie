//! Template forms carry no editable session data. Bind the choice to the
//! exact trust snapshot that supplied the description on the page.

use super::{Console, csrf_input, err_bad_request, err_forbidden, error, esc, fail, field};
use crate::console::{Action, config::SessionTemplate, lock};
use crate::secrets::valid_name;
use std::fmt::Write as _;
use std::sync::Arc;

fn binding(selector: &str, revision: u64) -> String {
    format!("session-template:{revision}:{selector}")
}

pub(super) fn create(
    console: &Console,
    pairs: &[(String, String)],
    email: &str,
) -> Result<String, error::CreateSessionError> {
    let selector = field(pairs, "template");
    let csrf = field(pairs, "csrf");
    let Some((vault, name)) = selector
        .split_once('/')
        .filter(|(v, n)| pairs.len() == 2 && !csrf.is_empty() && valid_name(v) && valid_name(n))
    else {
        return Err(err_bad_request("Invalid session template form.").into());
    };
    let revision = lock(&console.inner).trust_revision;
    if !console.take_csrf(csrf, &binding(selector, revision), email) {
        return Err(err_forbidden("Invalid or expired template form. Reload the page.").into());
    }
    // A reload may race CSRF consumption. Recheck under the issuance lock.
    console
        .create_template_session(email, vault, name, revision)
        .map_err(fail)
}

pub(super) fn render(body: &mut String, console: &Console, email: &str) {
    let (config, revision) = {
        let inner = lock(&console.inner);
        (Arc::clone(&inner.config), inner.trust_revision)
    };
    let mut first = true;
    for vault in config
        .vaults
        .iter()
        .filter(|v| v.approvers.allows(email, false))
    {
        for template in &vault.session_templates {
            if first {
                body.push_str("<h2>Session templates</h2><p>Creates an editable session with the grants shown. Tool grants override whole-service grants. Rules, overlapping tools and approval requirements still apply. Check the policy before sharing the token.</p>");
                first = false;
            }
            let selector = format!("{}/{}", vault.name, template.name);
            let _ = write!(
                body,
                "<section><h3>{}</h3><p>Vault {} · expires in {} h</p><ul>",
                esc(&template.name),
                esc(&vault.name),
                template.hours
            );
            for name in &template.services {
                let service = config
                    .service(&vault.name, name)
                    .expect("validated service");
                describe(body, template, service);
            }
            body.push_str("</ul>");
            if console.break_glass.is_some() && template.has_standing_allow() {
                body.push_str(
                    "<p>Unavailable: standing allow grants disabled during break-glass mode.</p>",
                );
            } else {
                let _ = write!(
                    body,
                    r#"<form method="post" action="/sessions"><input type="hidden" name="template" value="{}">{}<button type="submit">Create {}</button></form>"#,
                    esc(&selector),
                    csrf_input(console, &binding(&selector, revision), email),
                    esc(&selector)
                );
            }
            body.push_str("</section>");
        }
    }
}

fn describe(
    body: &mut String,
    template: &SessionTemplate,
    service: &crate::console::config::Service,
) {
    let grant = |tool: Option<&str>| {
        template
            .grants
            .iter()
            .find(|g| g.service == service.name && g.tool.as_deref() == tool)
            .map(|g| g.permission)
    };
    let _ = write!(body, "<li><strong>{}</strong>", esc(&service.name));
    let whole = grant(None);
    if let Some(permission) = whole {
        let _ = write!(body, " · whole-service grant: {}", permission.label());
    } else if service.tools.is_empty() {
        let _ = write!(body, " · inherited: {}", service.permission.label());
    }
    if service.two_person || service.step_up {
        body.push_str(" · fresh approval required");
    }
    if service.rules.iter().any(|r| r.action == Action::Allow) {
        body.push_str(" · allow rules can override configured permissions, even on unmatched paths, but not a Never grant");
    }
    if !service.tools.is_empty() {
        body.push_str("<ul>");
        for tool in &service.tools {
            let (source, permission) = match (grant(Some(&tool.name)), whole) {
                (Some(p), _) => ("grant", p),
                (None, Some(p)) => ("whole-service grant", p),
                (None, None) => ("inherited", tool.permission),
            };
            let _ = write!(
                body,
                "<li>{} · {source}: {}</li>",
                esc(&tool.name),
                permission.label()
            );
        }
        body.push_str("</ul>");
    }
    body.push_str("</li>");
}
