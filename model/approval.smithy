$version: "2.0"
namespace com.smangings.boopie

use aws.protocols#restJson1

@mediaType("text/html; charset=utf-8")
blob Html

/// No @mediaType. restJson1 then accepts any request Content-Type, including
/// application/x-www-form-urlencoded;charset=UTF-8. The handler still requires
/// the essence application/x-www-form-urlencoded.
blob FormBody

/// No @mediaType, so Accept is not checked. Middleware sets text/plain.
blob HealthBody

@restJson1
service ApprovalService {
    version: "2026-12-13"
    operations: [
        GetIndex,
        GetRequest,
        ApproveRequest,
        DenyRequest,
        RevokeWindow,
        DenyListAdd,
        DenyListRemove,
        DenyListRemovePsk,
        GetHealth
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

@readonly
@http(method: "GET", uri: "/")
operation GetIndex {
    input: GetIndexInput
    output: GetIndexOutput
}

@input
structure GetIndexInput {}

@output
structure GetIndexOutput with [HtmlPageFields] {}

@readonly
@http(method: "GET", uri: "/r/{id}")
operation GetRequest {
    input: GetRequestInput
    output: GetRequestOutput
    errors: [NotFound]
}

@input
structure GetRequestInput {
    @required
    @httpLabel
    id: String
}

@output
structure GetRequestOutput with [HtmlPageFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/r/{id}/approve", code: 303)
operation ApproveRequest {
    input: ApproveRequestInput
    output: ApproveRequestOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure ApproveRequestInput with [FormRequestFields] {}

@output
structure ApproveRequestOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/r/{id}/deny", code: 303)
operation DenyRequest {
    input: DenyRequestInput
    output: DenyRequestOutput
    errors: [Forbidden, NotFound, BadRequest, InternalError]
}

@input
structure DenyRequestInput with [FormRequestFields] {}

@output
structure DenyRequestOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/windows/revoke", code: 303)
operation RevokeWindow {
    input: RevokeWindowInput
    output: RevokeWindowOutput
    errors: [Forbidden, BadRequest]
}

@input
structure RevokeWindowInput with [FormFields] {}

@output
structure RevokeWindowOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/deny-list/add", code: 303)
operation DenyListAdd {
    input: DenyListAddInput
    output: DenyListAddOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure DenyListAddInput with [FormFields] {}

@output
structure DenyListAddOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/deny-list/remove", code: 303)
operation DenyListRemove {
    input: DenyListRemoveInput
    output: DenyListRemoveOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure DenyListRemoveInput with [FormFields] {}

@output
structure DenyListRemoveOutput with [SeeOtherFields] {}

@suppress(["HttpResponseCodeSemantics"])
@http(method: "POST", uri: "/deny-list/remove-psk", code: 303)
operation DenyListRemovePsk {
    input: DenyListRemovePskInput
    output: DenyListRemovePskOutput
    errors: [Forbidden, BadRequest, InternalError]
}

@input
structure DenyListRemovePskInput with [FormFields] {}

@output
structure DenyListRemovePskOutput with [SeeOtherFields] {}

@readonly
@http(method: "GET", uri: "/healthz")
operation GetHealth {
    input: GetHealthInput
    output: GetHealthOutput
}

@input
structure GetHealthInput {}

@output
structure GetHealthOutput {
    @required
    @httpPayload
    body: HealthBody
}
