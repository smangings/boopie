"""Runtime for the generated boopie clients.

The official Smithy clients provide the operation methods and wire bindings.
This adapter adds form encoding, a direct bounded transport, HTML errors,
redirect validation and safe-to-print results.

What it guarantees:

- Redirects are never followed. A ``303`` is the result of a form POST, and its
  ``Location`` is part of the output.
- Every state-changing request carries ``Origin`` (the endpoint's origin unless
  set) and ``Sec-Fetch-Site: same-origin``, which the pages require.
- The headers you pass (a login-gate credential, say) are never put in an
  error, and a client's ``repr`` shows only its endpoint.
- A response body is a ``Payload``. Its ``repr`` and ``str`` are its type and
  size; only ``text()`` or ``bytes()`` give the content, so logging a response
  never prints a page that holds a session token.
- Errors print fixed messages. Only ``server_message()`` returns untrusted text.
- Proxy variables (``HTTP_PROXY`` and the like) are ignored unless you pass
  your own ``opener``.
"""

from __future__ import annotations

import errno
import html
import http.client
import json
import logging
import math
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from smithy_core.client import RequestPipeline
from smithy_core.retries import RetryStrategyOptions
from smithy_core.schemas import APIOperation
from smithy_core.traits import HTTPErrorTrait, HTTPTrait
from smithy_http import HTTPRequest, HTTPResponse, tuples_to_fields

VERSION = "0.1.0"

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024
MAX_MESSAGE = 200

HeaderSource = Union[Mapping[str, str], Callable[[], Mapping[str, str]]]

#: Form fields. A mapping may repeat a name with a list, as the session forms do
#: for ``service``. ``str`` or ``bytes`` are sent as given, already encoded.
FormInput = Union[
    str,
    bytes,
    Mapping[str, Union[str, Sequence[str]]],
    Sequence[Tuple[str, str]],
]


# ---- results and errors ----


class Payload:
    """A response body. ``repr`` and ``str`` show its type and size, never its content."""

    __slots__ = ("_data", "_charset", "content_type")

    def __init__(self, data: bytes, content_type: str) -> None:
        self._data = bytes(data)
        self._charset = _charset(content_type)
        # Even a syntactically valid subtype can contain a reflected secret.
        media = content_type.partition(";")[0].strip().lower()
        allowed = ("text/html", "text/plain", "application/json", "application/octet-stream")
        self.content_type = media if media in allowed else ""

    @property
    def size(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def bytes(self) -> bytes:
        """The body."""
        return self._data

    def text(self) -> str:
        """The body decoded with its charset, UTF-8 by default."""
        return _decode(self._data, self._charset)

    def __repr__(self) -> str:
        return f"<Payload {self.content_type or '(no content type)'}, {self.size} bytes>"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Payload):
            return NotImplemented
        return self.content_type == other.content_type and self._data == other._data

    __hash__ = None  # type: ignore[assignment]


@dataclass(frozen=True, slots=True)
class Page:
    body: Payload
    location: str | None = field(default=None, repr=False)


class ServiceError(Exception):
    """The server answered with a status other than the operation's.

    Modeled errors are subclasses, one per error shape (``NotFound``,
    ``Forbidden``, ...). A status no modeled error claims, such as a login gate's
    401, raises a plain ``ServiceError``.
    """

    __slots__ = ("_server_message",)
    shape_id = ""
    error_name = "ServiceError"
    http_status = 0
    fault = "client"

    def __init__(self, operation: str, status: int, server_message: str) -> None:
        reason = "unexpected redirect" if 300 <= status < 400 else self.error_name
        super().__init__(f"{operation} failed: {reason} (HTTP {status})")
        self.operation = operation
        self.status = status
        self._server_message = server_message
        self.fault = "server" if status >= 500 else "client"

    def server_message(self) -> str:
        """Untrusted server text, up to 200 characters. Can contain credentials; do not log."""
        return self._server_message


class Forbidden(ServiceError):
    error_name = "Forbidden"


class NotFound(ServiceError):
    error_name = "NotFound"


class InternalError(ServiceError):
    error_name = "InternalError"


class BadRequest(ServiceError):
    error_name = "BadRequest"


_ERRORS = {cls.error_name: cls for cls in (Forbidden, NotFound, InternalError, BadRequest)}

_FAILURES = {
    "ETIMEDOUT": "timed out",
    "ECONNREFUSED": "connection refused",
    "ENOTFOUND": "host not found",
    "ECONNRESET": "connection reset",
    "TLS_ERROR": "TLS verification failed",
    "INVALID_RESPONSE": "malformed response",
    "RESPONSE_TOO_LARGE": "response too large",
    "REQUEST_FAILED": "request failed",
}


class TransportError(Exception):
    """No usable response: the connection failed, timed out, or the reply was malformed or too large."""

    def __init__(self, operation: str, code: str) -> None:
        super().__init__(f"{operation}: {_FAILURES[code]}")
        self.operation = operation
        self.code = code


# ---- the client ----


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # Don't even parse the target as a URL; validate the raw header ourselves.
    def http_error_302(self, req, fp, code, msg, headers):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def default_opener(context: Optional[ssl.SSLContext] = None) -> urllib.request.OpenerDirector:
    """An opener that follows no redirect and uses no proxy."""
    handlers: List[urllib.request.BaseHandler] = [
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
    ]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


class _PagePipeline(RequestPipeline):
    # The stock pipeline logs input models, query strings and deserialized pages
    # at DEBUG. Don't change the application's logger or share this one with it.
    _logger = logging.Logger("page", level=logging.CRITICAL + 1)


def page_routes(models: Any) -> list[list[str]]:
    routes = []
    for name in models._operation_names:
        http_trait = getattr(models, name).schema.expect_trait(HTTPTrait)
        if http_trait.method == "GET" and http_trait.code == 200:
            routes.append(http_trait.path.pattern[1:].split("/"))
    return routes


class ClientBase:
    """Mixin for the generated sync clients. The SDK owns request serialization."""

    _pipeline_type = _PagePipeline
    _routes: list[list[str]]

    def __init__(
        self,
        endpoint: str,
        *,
        headers: Optional[HeaderSource] = None,
        origin: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        ssl_context: Optional[ssl.SSLContext] = None,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        """Make a client.

        ``endpoint`` is the base URL of the page as your login gate serves it,
        for example ``https://approvals.example.com``; a path prefix is kept. It
        must not carry a user name or password: pass the gate's credential in
        ``headers``, a mapping or a function that returns one per request.
        ``origin`` is sent on state-changing requests and must equal the
        server's configured origin; it defaults to the endpoint's. ``opener``
        replaces the transport; it must not follow redirects.
        """
        parts = urllib.parse.urlsplit(endpoint)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("endpoint must be an http or https URL")
        if parts.username is not None or parts.password is not None:
            raise ValueError(
                "endpoint must not carry a user name or password; "
                "pass the login gate's credential in headers"
            )
        if parts.query or parts.fragment:
            raise ValueError("endpoint must not have a query or fragment")
        url_origin = f"{parts.scheme}://{parts.netloc}"
        self._url_origin = url_origin
        self._base_path = parts.path.rstrip("/")
        self.endpoint = url_origin + self._base_path
        origin = url_origin if origin is None else origin
        check = urllib.parse.urlsplit(origin)
        if (
            check.scheme not in ("http", "https")
            or not check.netloc
            or check.path
            or check.query
            or check.fragment
            or check.username is not None
        ):
            raise ValueError("origin must be scheme://host[:port] with no path")
        self.origin = origin
        self._headers = headers
        self._timeout = _positive(timeout, "timeout")
        self._max_response_bytes = int(_positive(max_response_bytes, "max_response_bytes"))
        self._opener = opener if opener is not None else default_opener(ssl_context)
        # A call-local transport is installed below. Fail closed if not installed;
        # never default to the SDK's own HTTP client or retry a one-use form.
        super().__init__(endpoint_uri=self.endpoint, transport=object(),
                         retry_strategy=RetryStrategyOptions(max_attempts=1))

    def __repr__(self) -> str:
        return f"{type(self).__name__}(endpoint={self.endpoint!r})"

    def _invoke(self, inputs, operation: APIOperation, default_plugins, plugins) -> Page:
        if plugins:
            raise TypeError("page clients do not accept transport overrides per call")
        trait = operation.schema.expect_trait(HTTPTrait)
        name = operation.schema.id.name
        values = dict(inputs) if isinstance(inputs, dict) else {
            key: getattr(inputs, key) for key in operation.input_schema.members
        }
        timeout = _positive(values.pop("timeout", self._timeout), "timeout")
        for label in re.findall(r"\{(\w+)\}", trait.path.pattern):
            if not isinstance(values.get(label), str) or values[label] in ("", ".", ".."):
                raise ValueError(f"{name}: invalid path label")
        if trait.method == "POST":
            if values.get("form") is None:
                raise TypeError(f"{name}: form is required")
            values["form"] = encode_form(values["form"])
        transport = _PageTransport(self, operation, timeout)

        def install(config):
            config.transport = transport

        try:
            result = super()._invoke(values, operation, default_plugins, [install])
            return Page(Payload(result.body, transport.content_type), getattr(result, "location", None))
        except Exception:
            # Do not retain SDK exceptions, metadata, or chained transport errors.
            problem = transport.problem or TransportError(name, "REQUEST_FAILED")
        raise problem

    def _user_headers(self) -> Mapping[str, str]:
        source = self._headers
        if source is None:
            return {}
        value = source() if callable(source) else source
        return dict(value)


class _PageTransport:
    def __init__(self, client: ClientBase, operation: APIOperation, timeout: float):
        self.client = client
        self.operation = operation
        self.timeout = timeout
        self.content_type = ""
        self.problem: ServiceError | TransportError | None = None

    def send(self, request: HTTPRequest) -> HTTPResponse:
        client = self.client
        trait = self.operation.schema.expect_trait(HTTPTrait)
        # Bind the generated path/query to the originally configured gate only.
        url = client._url_origin + request.destination.path
        if request.destination.query:
            url += "?" + request.destination.query
        try:
            headers = {k.lower(): v for k, v in client._user_headers().items()}
            headers.setdefault("user-agent", f"boopie-client-python/{VERSION}")
            body = None
            if request.method == "POST":
                body = request.consume_body()
                headers["content-type"] = "application/x-www-form-urlencoded"
                headers["origin"] = client.origin
                headers["sec-fetch-site"] = "same-origin"
            wire = urllib.request.Request(url, data=body, headers=headers, method=request.method)
            try:
                response = client._opener.open(wire, timeout=self.timeout)
            except urllib.error.HTTPError as err:
                response = err
            with response:
                status = response.status
                reply_headers = response.headers
                data = _read(response, client._max_response_bytes)
            if not isinstance(status, int) or not 100 <= status <= 599:
                raise http.client.HTTPException()
        except Exception as err:
            self.problem = TransportError(self.operation.schema.id.name, _failure(err))
            raise RuntimeError("transport failed") from None

        self.content_type = reply_headers.get("content-type", "")
        locations = _header_values(reply_headers, "Location")
        if status != trait.code or (
            status == 303 and not _valid_location(client._routes, client._base_path, locations)
        ):
            self.problem = _to_error(self.operation, status, reply_headers, self.content_type, data)
            raise RuntimeError("page refused")
        # Only a validated 303 may be presented to restJson1 as a successful response.
        fields = tuples_to_fields([("Location", locations[0])] if status == 303 else [])
        return HTTPResponse(status=200, fields=fields, body=data)


# ---- reading pages ----


@dataclass(frozen=True)
class PageForm:
    """A form on a page, with the values of its hidden inputs (such as ``csrf``)."""

    action: str
    method: str
    fields: Mapping[str, str]


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: List[PageForm] = []
        self._current: Optional[Tuple[str, str, Dict[str, str]]] = None

    def _close(self) -> None:
        if self._current is not None:
            action, method, fields = self._current
            self.found.append(PageForm(action, method, dict(fields)))
            self._current = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        values: Dict[str, str] = {}
        for key, value in attrs:
            values.setdefault(key, value or "")
        if tag == "form":
            self._close()
            self._current = (values.get("action", ""), values.get("method", "get").lower(), {})
        elif tag == "input" and self._current is not None:
            name = values.get("name")
            if values.get("type", "").lower() == "hidden" and name is not None:
                self._current[2].setdefault(name, values.get("value", ""))

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._close()

    def close(self) -> None:
        super().close()
        self._close()


def forms(page: Union[Payload, str]) -> List[PageForm]:
    """Every form on a page, in order."""
    parser = _FormParser()
    parser.feed(page.text() if isinstance(page, Payload) else page)
    parser.close()
    return parser.found


def form_fields(
    page: Union[Payload, str],
    action: str,
    match: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """The hidden fields of the first form posting to ``action``.

    With ``match``, the form's hidden fields must include every pair in it. Merge
    your own fields over the result: ``{**form_fields(page, "/r/abc/approve"),
    "mode": "once"}``.
    """
    want = dict(match or {})
    for form in forms(page):
        if form.action == action and all(form.fields.get(k) == v for k, v in want.items()):
            return dict(form.fields)
    raise LookupError(f"no form posts to {action}")


# ---- helpers ----


def _positive(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive number")
    return float(value)


def encode_form(value: FormInput) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    pairs: List[Tuple[str, str]] = []
    items: Iterable[Any] = value.items() if isinstance(value, Mapping) else value
    for item in items:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise TypeError("form pairs must be (name, value)")
        key, field = item
        fields = [field] if isinstance(field, str) or not isinstance(value, Mapping) else field
        for one in fields:
            if not isinstance(key, str) or not isinstance(one, str):
                raise TypeError("form fields must be strings")
            pairs.append((key, one))
    return urllib.parse.urlencode(pairs).encode("ascii")


class _TooLarge(Exception):
    pass


def _read(response: Any, limit: int) -> bytes:
    declared = response.headers.get("content-length")
    if declared is not None:
        if not re.fullmatch(r"[0-9]+", declared.strip()):
            raise http.client.HTTPException()
        if int(declared) > limit:
            raise _TooLarge()
    data = response.read(limit + 1)
    if len(data) > limit:
        raise _TooLarge()
    if declared is not None and len(data) != int(declared):
        raise http.client.HTTPException()
    return data


def _failure(err: object) -> str:
    if isinstance(err, urllib.error.URLError):
        err = err.reason
    if isinstance(err, _TooLarge):
        return "RESPONSE_TOO_LARGE"
    if isinstance(err, http.client.HTTPException):
        return "INVALID_RESPONSE"
    if isinstance(err, (socket.timeout, TimeoutError)):
        return "ETIMEDOUT"
    if isinstance(err, socket.gaierror):
        return "ENOTFOUND"
    if isinstance(err, ssl.SSLCertVerificationError):
        return "TLS_ERROR"
    if isinstance(err, OSError):
        if err.errno == errno.ECONNREFUSED:
            return "ECONNREFUSED"
        if err.errno == errno.ECONNRESET:
            return "ECONNRESET"
    return "REQUEST_FAILED"


def _header_values(headers: Any, name: str) -> List[str]:
    if hasattr(headers, "get_all"):
        return headers.get_all(name, [])
    return [v for k, v in headers.items() if k.lower() == name.lower()]


def _valid_location(routes: list[list[str]], base: str, values: List[str]) -> bool:
    if len(values) != 1 or not re.fullmatch(r"/[a-zA-Z0-9._~/-]{0,2047}", values[0]):
        return False
    path = values[0]
    if "//" in path or any(s in (".", "..") for s in path.split("/")):
        return False

    def matches(candidate: str) -> bool:
        parts = candidate[1:].split("/")
        return any(
            len(route) == len(parts) and all(
                bool(part) if segment.startswith("{") else part == segment
                for segment, part in zip(route, parts)
            )
            for route in routes
        )

    return matches(path) or (bool(base) and path.startswith(base + "/") and matches(path[len(base):]))


def _to_error(
    op: APIOperation, status: int, headers: Any, content_type: str, data: bytes
) -> ServiceError:
    message = _server_message(content_type, data)
    if 300 <= status < 400:
        return ServiceError(op.schema.id.name, status, message)
    named = headers.get("x-amzn-errortype", "").split(":")[0].split("#")[-1]
    errors = {s.id.name: s.expect_trait(HTTPErrorTrait).document_value for s in op.error_schemas}
    if named not in errors:
        named = next((key for key, code in errors.items() if code == status), "")
    return _ERRORS.get(named, ServiceError)(op.schema.id.name, status, message)


_PARA = re.compile(r"<p(?:\s[^>]*)?>(.*?)</p>", re.IGNORECASE | re.DOTALL)
_TITLE = re.compile(r"<title>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_BODY = re.compile(r"<body[\s>]", re.IGNORECASE)
_TAGS = re.compile(r"<[^>]*>")
_SPACE = re.compile(r"[\x00-\x1f\x7f\s]+")


def _server_message(content_type: str, data: bytes) -> str:
    """The server's short message: ``message`` of a JSON body, or the first paragraph of a page."""
    text = _decode(data[: 64 * 1024], _charset(content_type))
    lowered = content_type.lower()
    message = ""
    if "json" in lowered or text.lstrip().startswith("{"):
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            value = parsed.get("message", parsed.get("Message"))
            message = value if isinstance(value, str) else ""
    elif "html" in lowered or text.lstrip().startswith("<"):
        body = _BODY.search(text)
        found = _PARA.search(text, body.start() if body else 0) or _TITLE.search(text)
        message = html.unescape(_TAGS.sub("", found.group(1))) if found else ""
    else:
        message = next((line for line in text.splitlines() if line.strip()), "")
    message = _SPACE.sub(" ", message).strip()
    if len(message) > MAX_MESSAGE:
        message = message[: MAX_MESSAGE - 1] + "…"
    return message


_CHARSET = re.compile(r"charset\s*=\s*\"?([^\";\s]+)", re.IGNORECASE)


def _charset(content_type: str) -> str:
    found = _CHARSET.search(content_type)
    charset = found.group(1).lower() if found else "utf-8"
    # Never invoke arbitrary codecs named by an untrusted header.
    if charset in ("utf-8", "utf8", "us-ascii", "iso-8859-1", "latin-1", "windows-1252"):
        return charset
    return "utf-8"


def _decode(data: bytes, charset: str) -> str:
    return data.decode(charset, errors="replace")
