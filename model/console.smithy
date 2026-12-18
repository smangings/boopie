$version: "2.0"

namespace com.smangings.boopie.console

use aws.protocols#restJson1

/// A second service, not more operations on ApprovalService.
///
/// The phone page and the console are different processes, and both serve
/// `GET /` and `GET /healthz`. One Smithy service cannot bind two operations
/// to the same method and URI, and its generated builder requires every
/// operation to be registered. A second service keeps each binary from
/// stubbing the other's routes.

@mediaType("text/html; charset=utf-8")
blob Html

/// No @mediaType. restJson1 then accepts any request Content-Type, including
/// application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
/// the essence application/x-www-form-urlencoded.
blob FormBody

/// No @mediaType, so Accept is not checked. Middleware sets text/plain.
blob HealthBody

@restJson1
service ConsoleService {
    version: "2026-12-15"
    operations: [
        GetOverview,
        ListMachines,
        CreateMachine,
        ChangeMachine,
        GetConnection,
        DecideConnection,
        GetActivity,
        SetKillSwitch,
        ChangeSecret,
        DecideSecretChange,
        ListSessions,
        CreateSession,
        NewSession,
        GetSession,
        GetSessionToken,
        GrantSession,
        RevokeSessionGrant,
        SetSessionServices,
        SetSessionExpiry,
        EndSession,
        GetApproval,
        ApproveProxyRequest,
        DenyProxyRequest,
        RevokeApprovalWindow,
        ListOauthApps,
        ConnectOauthApp,
        FinishOauthConsent,
        DisconnectOauthApp,
        GetProxyHealth
    ]
}

@error("client")
@httpError(403)
structure Forbidden {
    @required
    message: String
}

@error("client")
@httpError(404)
structure NotFound {
    @required
    message: String
}

@error("client")
@httpError(400)
structure BadRequest {
    @required
    message: String
}

@error("server")
@httpError(500)
structure InternalError {
    @required
    message: String
}

@mixin
structure HtmlPageFields {
    @required
    @httpPayload
    body: Html
}

@mixin
structure SeeOtherFields {
    @required
    @httpHeader("Location")
    location: String

    @required
    @httpPayload
    body: Html
}

@mixin
structure FormRequestFields {
    @required
    @httpLabel
    id: String

    @required
    @httpPayload
    form: FormBody
}

@mixin
structure FormFields {
    @required
    @httpPayload
    form: FormBody
}

@mixin
structure IdFields {
    @required
    @httpLabel
    id: String
}

@readonly
@http(method: "GET", uri: "/")
operation GetOverview {
    input: GetOverviewInput
    output: GetOverviewOutput
}

@input
structure GetOverviewInput {}

@output
structure GetOverviewOutput with [HtmlPageFields] {}

/// Recorded proxy decisions, newest first. UTC range is [since, until).
@readonly
@http(method: "GET", uri: "/activity")
operation GetActivity {
    input: GetActivityInput
    output: GetActivityOutput
    errors: [BadRequest, InternalError]
}

@input
structure GetActivityInput {
    @httpQuery("session")
    session: String

    @httpQuery("service")
    service: String

    @httpQuery("outcome")
    outcome: String

    @httpQuery("since")
    since: String

    @httpQuery("until")
    until: String
}

@output
structure GetActivityOutput with [HtmlPageFields] {}

@readonly
@http(method: "GET", uri: "/machines")
operation ListMachines {
    input: ListMachinesInput
    output: ListMachinesOutput
}

@input
structure ListMachinesInput {}

@output
structure ListMachinesOutput with [HtmlPageFields] {}

/// Only this response contains the machine key.
@http(method: "POST", uri: "/machines")
operation CreateMachine {
    input: CreateMachineInput
    output: CreateMachineOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure CreateMachineInput with [FormFields] {}

@output
structure CreateMachineOutput with [HtmlPageFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/machines/{id}/{action}", code: 303)
operation ChangeMachine {
    input: ChangeMachineInput
    output: ChangeMachineOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure ChangeMachineInput with [FormRequestFields] {
    @required
    @httpLabel
    action: String
}

@output
structure ChangeMachineOutput with [SeeOtherFields] {}

@readonly
@http(method: "GET", uri: "/connect/{id}")
operation GetConnection {
    input: GetConnectionInput
    output: GetConnectionOutput
    errors: [NotFound]
}

@input
structure GetConnectionInput with [IdFields] {}

@output
structure GetConnectionOutput with [HtmlPageFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/connect/{id}/{action}", code: 303)
operation DecideConnection {
    input: DecideConnectionInput
    output: DecideConnectionOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure DecideConnectionInput with [FormRequestFields] {
    @required
    @httpLabel
    action: String
}

@output
structure DecideConnectionOutput with [SeeOtherFields] {}

/// Pause at the overview's switch revision. Resume requires the operator socket.
@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/kill-switch", code: 303)
operation SetKillSwitch {
    input: SetKillSwitchInput
    output: SetKillSwitchOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure SetKillSwitchInput with [FormFields] {}

@output
structure SetKillSwitchOutput with [SeeOtherFields] {}

/// Submit a write-only change. The payload may contain a new secret value.
@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/secret-changes", code: 303)
operation ChangeSecret {
    input: ChangeSecretInput
    output: ChangeSecretOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
@sensitive
structure ChangeSecretInput with [FormFields] {}

@output
structure ChangeSecretOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/secret-changes/{id}/decision", code: 303)
operation DecideSecretChange {
    input: DecideSecretChangeInput
    output: DecideSecretChangeOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure DecideSecretChangeInput with [FormRequestFields] {}

@output
structure DecideSecretChangeOutput with [SeeOtherFields] {}

@readonly
@http(method: "GET", uri: "/sessions")
operation ListSessions {
    input: ListSessionsInput
    output: ListSessionsOutput
}

@input
structure ListSessionsInput {}

@output
structure ListSessionsOutput with [HtmlPageFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/sessions", code: 303)
operation CreateSession {
    input: CreateSessionInput
    output: CreateSessionOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure CreateSessionInput with [FormFields] {}

@output
structure CreateSessionOutput with [SeeOtherFields] {}

/// `/session/new`, not `/sessions/new`. smithy-rs 0.70 ranks routes by
/// segment count only, and `GET /sessions/{id}` is registered first, so that
/// label would swallow the literal and this page would 404.
@readonly
@http(method: "GET", uri: "/session/new")
operation NewSession {
    input: NewSessionInput
    output: NewSessionOutput
}

@input
structure NewSessionInput {}

@output
structure NewSessionOutput with [HtmlPageFields] {}

@readonly
@http(method: "GET", uri: "/sessions/{id}")
operation GetSession {
    input: GetSessionInput
    output: GetSessionOutput
    errors: [NotFound]
}

@input
structure GetSessionInput with [IdFields] {}

@output
structure GetSessionOutput with [HtmlPageFields] {}

@readonly
@http(method: "GET", uri: "/sessions/{id}/token")
operation GetSessionToken {
    input: GetSessionTokenInput
    output: GetSessionTokenOutput
    errors: [NotFound]
}

@input
structure GetSessionTokenInput with [IdFields] {}

@output
structure GetSessionTokenOutput with [HtmlPageFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/sessions/{id}/grant", code: 303)
operation GrantSession {
    input: GrantSessionInput
    output: GrantSessionOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure GrantSessionInput with [FormRequestFields] {}

@output
structure GrantSessionOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/sessions/{id}/revoke", code: 303)
operation RevokeSessionGrant {
    input: RevokeSessionGrantInput
    output: RevokeSessionGrantOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure RevokeSessionGrantInput with [FormRequestFields] {}

@output
structure RevokeSessionGrantOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/sessions/{id}/services", code: 303)
operation SetSessionServices {
    input: SetSessionServicesInput
    output: SetSessionServicesOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure SetSessionServicesInput with [FormRequestFields] {}

@output
structure SetSessionServicesOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/sessions/{id}/expiry", code: 303)
operation SetSessionExpiry {
    input: SetSessionExpiryInput
    output: SetSessionExpiryOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure SetSessionExpiryInput with [FormRequestFields] {}

@output
structure SetSessionExpiryOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/sessions/{id}/end", code: 303)
operation EndSession {
    input: EndSessionInput
    output: EndSessionOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure EndSessionInput with [FormRequestFields] {}

@output
structure EndSessionOutput with [SeeOtherFields] {}

@readonly
@http(method: "GET", uri: "/approvals/{id}")
operation GetApproval {
    input: GetApprovalInput
    output: GetApprovalOutput
    errors: [NotFound]
}

@input
structure GetApprovalInput with [IdFields] {}

@output
structure GetApprovalOutput with [HtmlPageFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/approvals/{id}/approve", code: 303)
operation ApproveProxyRequest {
    input: ApproveProxyRequestInput
    output: ApproveProxyRequestOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure ApproveProxyRequestInput with [FormRequestFields] {}

@output
structure ApproveProxyRequestOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/approvals/{id}/deny", code: 303)
operation DenyProxyRequest {
    input: DenyProxyRequestInput
    output: DenyProxyRequestOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure DenyProxyRequestInput with [FormRequestFields] {}

@output
structure DenyProxyRequestOutput with [SeeOtherFields] {}

/// Closes one approval window for the session before it ends. The form
/// names the service and, when the window is for one tool, the tool.
@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/sessions/{id}/windows/revoke", code: 303)
operation RevokeApprovalWindow {
    input: RevokeApprovalWindowInput
    output: RevokeApprovalWindowOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure RevokeApprovalWindowInput with [FormRequestFields] {}

@output
structure RevokeApprovalWindowOutput with [SeeOtherFields] {}

@readonly
@http(method: "GET", uri: "/oauth")
operation ListOauthApps {
    input: ListOauthAppsInput
    output: ListOauthAppsOutput
}

@input
structure ListOauthAppsInput {}

@output
structure ListOauthAppsOutput with [HtmlPageFields] {}

/// Answers with a page that links to the provider, not a redirect: the
/// page's `form-action 'self'` would block a redirect to another origin
/// after a form post.
@http(method: "POST", uri: "/oauth/{id}/connect")
operation ConnectOauthApp {
    input: ConnectOauthAppInput
    output: ConnectOauthAppOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure ConnectOauthAppInput with [FormRequestFields] {}

@output
structure ConnectOauthAppOutput with [HtmlPageFields] {}

/// The provider sends the approver's browser here after consent. A GET that
/// changes state: it redeems a single-use state bound to the approver who
/// started the consent, so a forged link does nothing.
@suppress(["HttpMethodSemantics", "HttpResponseCodeSemantics"])
@http(method: "GET", uri: "/oauth/{name}/callback", code: 303)
operation FinishOauthConsent {
    input: FinishOauthConsentInput
    output: FinishOauthConsentOutput
    errors: [BadRequest, InternalError]
}

@input
structure FinishOauthConsentInput {
    @required
    @httpLabel
    name: String

    @httpQuery("iss")
    iss: String

    @httpQuery("state")
    state: String

    @httpQuery("code")
    code: String

    @httpQuery("error")
    error: String
}

@output
structure FinishOauthConsentOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/oauth/{id}/disconnect", code: 303)
operation DisconnectOauthApp {
    input: DisconnectOauthAppInput
    output: DisconnectOauthAppOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure DisconnectOauthAppInput with [FormRequestFields] {}

@output
structure DisconnectOauthAppOutput with [SeeOtherFields] {}

@readonly
@http(method: "GET", uri: "/healthz")
operation GetProxyHealth {
    input: GetProxyHealthInput
    output: GetProxyHealthOutput
}

@input
structure GetProxyHealthInput {}

@output
structure GetProxyHealthOutput {
    @required
    @httpPayload
    body: HealthBody
}
