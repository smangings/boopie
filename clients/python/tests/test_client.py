import errno
import http.client
import http.server
import json
import logging
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from boopie_client import Payload, ServiceError, TransportError  # noqa: E402
from boopie_client.approval import (  # noqa: E402
    ApprovalServiceClient,
    BadRequest,
    Forbidden,
    NotFound,
)
from boopie_client.console import ConsoleServiceClient  # noqa: E402

# Generated per run; stands in for a login-gate credential.
GATE = f"gate-{secrets.token_hex(8)}"
CSRF = f"csrf-{secrets.token_hex(8)}"


class Fake(http.server.BaseHTTPRequestHandler):
    seen = []
    reply = None

    def _handle(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length).decode()
        Fake.seen.append(
            {"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
             "body": body, "server": self.server}
        )
        status, headers, payload = Fake.reply(self) if Fake.reply else (200, {}, b"")
        try:
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            if "content-length" not in {k.lower() for k in headers}:
                self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the timeout test hangs up first

    do_GET = do_POST = _handle

    def log_message(self, *args):
        pass


def html(status, body, **headers):
    hdrs = {"content-type": "text/html; charset=utf-8"}
    hdrs.update({k.replace("_", "-"): v for k, v in headers.items()})
    return lambda _handler: (status, hdrs, body.encode())


def printed(err):
    return "\n".join(
        [str(err), repr(err), repr(err.args), repr(vars(err)),
         "".join(traceback.format_exception(type(err), err, err.__traceback__))]
    )


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        cls.server.daemon_threads = True
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Fake.seen = []
        Fake.reply = None

    def client(self, **options):
        options.setdefault("headers", {"Authorization": f"Bearer {GATE}"})
        endpoint = options.pop("endpoint", f"{self.base}/gate/")
        return ApprovalServiceClient(endpoint, **options)


class Requests(Base):
    def test_get_encodes_the_label_and_sends_no_origin(self):
        Fake.reply = html(200, "<!doctype html><p>request</p>")
        out = self.client().get_request(id="a b/c?d#e!'()*")
        req = Fake.seen[0]
        self.assertEqual(req["method"], "GET")
        self.assertEqual(req["path"], "/gate/r/a%20b%2Fc%3Fd%23e%21%27%28%29%2A")
        self.assertEqual(req["headers"]["Authorization"], f"Bearer {GATE}")
        self.assertNotIn("Origin", req["headers"])
        self.assertNotIn("Sec-Fetch-Site", req["headers"])
        self.assertTrue(req["headers"]["User-Agent"].startswith("boopie-client-python/"))
        self.assertIsInstance(out.body, Payload)
        self.assertEqual(out.body.text(), "<!doctype html><p>request</p>")
        with self.assertRaises(Exception):
            out.body = None  # frozen

    def test_post_sends_a_form_with_origin_and_a_repeated_field(self):
        Fake.reply = html(303, "<p>Redirecting</p>", location="/sessions/abc")
        admin = ConsoleServiceClient(self.base, headers={"Origin": "https://spoof.example.com"})
        out = admin.create_session(
            form={"csrf": CSRF, "label": "a b&c", "service": ["lab/up", "lab/down"]}
        )
        req = Fake.seen[0]
        self.assertEqual(req["method"], "POST")
        self.assertEqual(req["path"], "/sessions")
        self.assertEqual(req["headers"]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(req["headers"]["Origin"], self.base, "a header cannot replace the Origin")
        self.assertEqual(req["headers"]["Sec-Fetch-Site"], "same-origin")
        self.assertEqual(
            urllib.parse.parse_qsl(req["body"]),
            [("csrf", CSRF), ("label", "a b&c"), ("service", "lab/up"), ("service", "lab/down")],
        )
        self.assertEqual(out.location, "/sessions/abc")

    def test_form_as_pairs_string_or_bytes(self):
        Fake.reply = html(303, "", location="/")
        client = self.client()
        client.deny_list_add(form=[("csrf", CSRF), ("fp", "x")])
        client.deny_list_add(form="csrf=raw")
        client.deny_list_add(form=b"csrf=bytes")
        self.assertEqual([s["body"] for s in Fake.seen], [f"csrf={CSRF}&fp=x", "csrf=raw", "csrf=bytes"])

    def test_configured_origin(self):
        Fake.reply = html(303, "", location="/")
        self.client(origin="https://approvals.example.com").revoke_window(form={"csrf": CSRF})
        self.assertEqual(Fake.seen[0]["headers"]["Origin"], "https://approvals.example.com")

    def test_header_function_runs_per_request(self):
        Fake.reply = html(200, "ok")
        n = iter(range(1, 10))
        client = self.client(headers=lambda: {"Authorization": f"Bearer {GATE}-{next(n)}"})
        client.get_index()
        client.get_index()
        self.assertEqual(
            [s["headers"]["Authorization"] for s in Fake.seen], [f"Bearer {GATE}-1", f"Bearer {GATE}-2"]
        )

    def test_required_members_are_checked_before_sending(self):
        for label in ("", ".", ".."):
            with self.assertRaises(ValueError):
                self.client().get_request(id=label)
        with self.assertRaisesRegex(TypeError, "form is required"):
            self.client().approve_request(id="x", form=None)
        self.assertEqual(Fake.seen, [])


class Responses(Base):
    def test_a_redirect_is_not_followed(self):
        Fake.reply = html(302, "<p>Sign in</p>", location=f"{self.base}/login?next=%2F")
        with self.assertRaises(ServiceError) as ctx:
            self.client().get_index()
        self.assertEqual(ctx.exception.status, 302)
        self.assertEqual(str(ctx.exception), "GetIndex failed: unexpected redirect (HTTP 302)")
        self.assertEqual(len(Fake.seen), 1, "the redirect was not followed")

    def test_oauth_uses_the_modeled_status_not_the_request_method(self):
        admin = ConsoleServiceClient(self.base)
        Fake.reply = html(303, "", location="/oauth")
        with self.assertRaises(ServiceError):
            admin.connect_oauth_app(id="app", form={})
        consent = admin.finish_oauth_consent(name="app", code=GATE)
        self.assertEqual(consent.location, "/oauth")
        self.assertNotIn(GATE, repr(consent))
        self.assertEqual(len(Fake.seen), 2)

    def test_modeled_error_by_status_with_the_page_message(self):
        Fake.reply = html(404, "<!doctype html><title>Refused</title><body><p>Unknown &amp; gone.</p></body>")
        with self.assertRaises(NotFound) as ctx:
            self.client().get_request(id="x")
        err = ctx.exception
        self.assertEqual(str(err), "GetRequest failed: NotFound (HTTP 404)")
        self.assertEqual((err.status, err.operation, err.server_message()), (404, "GetRequest", "Unknown & gone."))

    def test_error_type_header_wins_and_json_message(self):
        def reply(_handler):
            return (
                400,
                {"content-type": "application/json", "x-amzn-errortype": "com.smangings.boopie#Forbidden:http://x"},
                json.dumps({"message": "typed"}).encode(),
            )

        Fake.reply = reply
        with self.assertRaises(Forbidden) as ctx:
            self.client().approve_request(id="x", form={})
        self.assertEqual(ctx.exception.server_message(), "typed")

    def test_unclaimed_status_is_a_plain_service_error(self):
        Fake.reply = html(401, "<p>Sign in first.</p>")
        with self.assertRaises(ServiceError) as ctx:
            self.client().get_request(id="x")
        self.assertIs(type(ctx.exception), ServiceError)
        self.assertEqual(ctx.exception.status, 401)
        Fake.reply = html(400, "<p>Bad request.</p>")
        with self.assertRaises(ServiceError) as ctx:
            self.client().get_index()
        self.assertNotIsInstance(ctx.exception, BadRequest)

    def test_message_is_capped_and_cleaned(self):
        Fake.reply = html(400, "<p>" + "x" * 300 + "\x07\n</p>")
        with self.assertRaises(BadRequest) as ctx:
            self.client().approve_request(id="x", form={})
        self.assertEqual(len(ctx.exception.server_message()), 200)
        self.assertNotIn("\x07", ctx.exception.server_message())

    def test_only_root_relative_redirects_to_this_services_get_routes(self):
        admin = ConsoleServiceClient(self.base + "/gate")
        for location in (
            None, "https://login.example.com/", self.base + "/", "//login.example.com/",
            "/oauth2/start?rd=%2F", "/elsewhere", "/r/x", f"/login/{GATE}", "/sessions/",
            "/sessions/..", "/sessions/%2e", "/sessions/a\\b", "/sessions/a#x", "/sessions/a\tb",
            "/sessions/é", "/sessions/" + "x" * 2048, "/\r\nLocation: /login",
        ):
            Fake.reply = html(303, "", location=location) if location else html(303, "")
            with self.assertRaises(ServiceError) as ctx:
                admin.end_session(id="abc", form={})
            self.assertEqual(str(ctx.exception), "EndSession failed: unexpected redirect (HTTP 303)")
            self.assertNotIn(GATE, printed(ctx.exception))
        for location in ("/", "/sessions/abc/token", "/gate/sessions/abc", f"/sessions/{GATE}"):
            Fake.reply = html(303, "", location=location)
            out = admin.end_session(id="abc", form={})
            self.assertEqual(out.location, location)
            self.assertNotIn(GATE, repr(out))

    def test_response_over_the_limit(self):
        Fake.reply = html(200, "x" * 2048)
        with self.assertRaisesRegex(TransportError, "response too large"):
            self.client(max_response_bytes=1024).get_index()

    def test_timeout(self):
        def slow(_handler):
            time.sleep(0.5)
            return 200, {}, b""

        Fake.reply = slow
        with self.assertRaisesRegex(TransportError, "timed out"):
            self.client(timeout=0.05).get_index()

    def test_refused_connection(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with self.assertRaises(TransportError) as ctx:
            self.client(endpoint=f"http://127.0.0.1:{port}").get_index()
        self.assertNotIn(GATE, printed(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_proxy_variables_are_ignored(self):
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake) as proxy:
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{proxy.server_address[1]}"
            try:
                subprocess.run(
                    [sys.executable, "-B", "-c", """
import sys, urllib.request
from boopie_client.approval import ApprovalServiceClient
urllib.request.urlopen(sys.argv[1] + "/").close()
ApprovalServiceClient(sys.argv[1], headers={"Authorization": "Bearer canary"}).get_index()
""", self.base],
                    cwd=Path(__file__).resolve().parent.parent, check=True, timeout=10,
                    env=dict(os.environ, HTTP_PROXY=url, http_proxy=url, NO_PROXY="", no_proxy=""),
                )
            finally:
                proxy.shutdown()
        # Control request reached the proxy; the SDK went directly to the page.
        self.assertEqual([s["server"] for s in Fake.seen], [proxy, self.server])
        self.assertEqual(Fake.seen[-1]["headers"]["Authorization"], "Bearer canary")

    def test_incomplete_read_is_a_malformed_response(self):
        opener = MagicMock()
        response = opener.open.return_value
        response.status, response.headers = 200, {}
        response.read.side_effect = http.client.IncompleteRead(GATE.encode())
        with self.assertRaisesRegex(TransportError, "malformed response") as ctx:
            self.client(opener=opener).get_index()
        self.assertEqual(ctx.exception.code, "INVALID_RESPONSE")
        self.assertIsNone(ctx.exception.__context__)
        self.assertNotIn(GATE, printed(ctx.exception))


class Secrets(Base):
    def test_smithy_debug_logs_and_query_errors_are_safe(self):
        client = ConsoleServiceClient(self.base, headers={"Authorization": f"Bearer {GATE}"})
        token = secrets.token_hex(32)
        with self.assertLogs(level="DEBUG") as logs:
            logging.debug("log capture active")
            Fake.reply = html(200, token)
            self.assertEqual(client.get_session_token(id="abc").body.text(), token)
            Fake.reply = html(303, "", location="/")
            client.end_session(id="abc", form={"csrf": CSRF})
            Fake.reply = html(500, f"<p>{GATE}</p>")
            with self.assertRaises(ServiceError) as ctx:
                client.finish_oauth_consent(name="app", state="x&y", code=GATE)
        self.assertEqual(len(Fake.seen), 3, "single-use calls must not retry")
        query = urllib.parse.urlsplit(Fake.seen[-1]["path"]).query
        self.assertEqual(urllib.parse.parse_qs(query), {"state": ["x&y"], "code": [GATE]})
        for value in (token, CSRF, GATE):
            self.assertNotIn(value, printed(ctx.exception))
            self.assertNotIn(value, "".join(logs.output))

    def test_transport_errors_drop_exception_text_and_context(self):
        for cause, code in (
            (OSError(errno.ECONNREFUSED, GATE), "ECONNREFUSED"),
            (urllib.error.URLError(GATE), "REQUEST_FAILED"),
            (http.client.BadStatusLine(GATE), "INVALID_RESPONSE"),
            (RuntimeError(GATE), "REQUEST_FAILED"),
        ):
            opener = MagicMock()
            opener.open.side_effect = cause
            try:
                self.client(opener=opener).get_index()
            except TransportError as err:
                self.assertEqual(err.code, code)
                self.assertIsNone(err.__cause__)
                self.assertIsNone(err.__context__)
                self.assertNotIn(GATE, printed(err))
            else:
                self.fail("expected a transport error")

    def test_reflections_require_explicit_access(self):
        for media, body in (
            ("text/html", f"<p>{GATE}</p>"), ("text/html", f"<title>{GATE}</title>"),
            ("application/json", json.dumps({"message": GATE})), ("text/plain", GATE),
        ):
            Fake.reply = html(401, body, content_type=media)
            try:
                self.client().get_index()
            except ServiceError as err:
                self.assertEqual(err.server_message(), GATE)
                self.assertNotIn(GATE, printed(err))
            else:
                self.fail("expected a service error")
        for media in (f"TEXT/PLAIN; charset=iso-8859-1; extra={GATE}", f"text/{GATE}; charset=iso-8859-1"):
            Fake.reply = lambda _: (200, {"content-type": media}, b"\xe9")
            out = self.client().get_index()
            self.assertEqual(out.body.text(), "é")
            self.assertNotIn(GATE, repr(out))

    def test_gate_credential_and_form_never_printed(self):
        client = self.client()
        self.assertNotIn(GATE, repr(client))
        self.assertNotIn(GATE, str(client))
        Fake.reply = html(403, f"<p>Refused.</p><p>{GATE}</p>")
        with self.assertRaises(Forbidden) as ctx:
            client.approve_request(id="x", form={"csrf": CSRF})
        self.assertNotIn(GATE, printed(ctx.exception))
        self.assertNotIn(CSRF, printed(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(ctx.exception.server_message(), "Refused.")

    def test_a_page_prints_as_type_and_size(self):
        token = "ab" * 32
        Fake.reply = html(200, f"<p><code>{token}</code></p>")
        out = ConsoleServiceClient(self.base).get_session_token(id="0" * 32)
        for shown in (repr(out), str(out), repr(out.body), str(out.body), f"{out.body}"):
            self.assertNotIn(token, shown)
        self.assertRegex(str(out.body), r"^<Payload text/html, \d+ bytes>$")
        self.assertIn(token, out.body.text())

    def test_machine_key_stays_out_of_output_errors_and_debug_logs(self):
        key = f"machine-{secrets.token_hex(16)}"
        client = ConsoleServiceClient(self.base, headers={"Authorization": f"Bearer {GATE}"})
        with self.assertLogs(level="DEBUG") as logs:
            logging.debug("log capture active")
            Fake.reply = html(200, f"<p>Machine created.</p><p><code>{key}</code></p>")
            out = client.create_machine(form={"csrf": CSRF, "label": "trial"})
            self.assertIn(key, out.body.text())
            for shown in (repr(out), str(out), repr(out.body), str(out.body), f"{out.body}"):
                self.assertNotIn(key, shown)
            Fake.reply = html(403, f"<p>Refused.</p><p>{key}</p>")
            with self.assertRaises(ServiceError) as ctx:
                client.create_machine(form={"csrf": CSRF, "label": "trial"})
        self.assertNotIn(key, printed(ctx.exception))
        self.assertNotIn(key, "".join(logs.output))
        self.assertEqual(ctx.exception.server_message(), "Refused.")

    def test_secret_change_value_stays_out_of_output_errors_and_debug_logs(self):
        secret = f"secret-{secrets.token_hex(16)}"
        client = ConsoleServiceClient(self.base, headers={"Authorization": f"Bearer {GATE}"})
        with self.assertLogs(level="DEBUG") as logs:
            logging.debug("log capture active")
            Fake.reply = html(303, "", location="/")
            out = client.change_secret(form={"csrf": CSRF, "value": secret})
            self.assertEqual(out.location, "/")
            self.assertIn(secret, Fake.seen[0]["body"])
            for shown in (repr(out), str(out), repr(out.body), str(out.body), f"{out.body}"):
                self.assertNotIn(secret, shown)
            Fake.reply = html(400, f"<p>Bad request.</p><p>{secret}</p>")
            with self.assertRaises(ServiceError) as ctx:
                client.change_secret(form={"csrf": CSRF, "value": secret})
        self.assertNotIn(secret, printed(ctx.exception))
        self.assertNotIn(CSRF, printed(ctx.exception))
        self.assertNotIn(secret, "".join(logs.output))

    def test_credential_in_endpoint_refused(self):
        with self.assertRaises(ValueError) as ctx:
            ApprovalServiceClient(f"https://user:{GATE}@approvals.example.com")
        self.assertNotIn(GATE, printed(ctx.exception))


class Options(unittest.TestCase):
    def test_endpoint_and_origin_checks(self):
        self.assertEqual(
            ApprovalServiceClient("https://example.com/approvals///").endpoint, "https://example.com/approvals"
        )
        with self.assertRaisesRegex(ValueError, "query or fragment"):
            ApprovalServiceClient("https://example.com/?a=1")
        with self.assertRaisesRegex(ValueError, "http or https"):
            ApprovalServiceClient("ftp://example.com")
        with self.assertRaisesRegex(ValueError, "no path"):
            ApprovalServiceClient("https://example.com", origin="https://example.com/x")
        with self.assertRaisesRegex(ValueError, "positive"):
            ApprovalServiceClient("https://example.com", timeout=0)


if __name__ == "__main__":
    unittest.main()
