"""Drives the real phone page and admin page with the generated clients.

Run by ``cargo test --test clients -- --ignored``, which serves both pages on
loopback behind a stand-in login gate and passes their URLs in the
environment. The last line of stdout is a JSON report. The Rust side checks
that nothing printed here holds the gate credential or a session token, so this
script prints its errors, clients and pages on purpose.
"""

import hashlib
import json
import os
import re
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from boopie_client import ServiceError, form_fields  # noqa: E402
from boopie_client.approval import ApprovalServiceClient  # noqa: E402
from boopie_client.approval import NotFound as PageNotFound  # noqa: E402
from boopie_client.console import ConsoleServiceClient, Forbidden, NotFound  # noqa: E402


def env(name):
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is not set; run this through cargo test --test clients -- --ignored")
    return value


GATE = {"Authorization": f"Bearer {env('BOOPIE_E2E_GATE')}"}
SERVICE = env("BOOPIE_E2E_SERVICE")


def show(label, value):
    print(label, repr(value), str(value))


def raises(kind, call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except ServiceError as err:
        show("expected error:", err)
        traceback.print_exc(file=sys.stdout)
        assert isinstance(err, kind), f"expected {kind.__name__}, got {err!r}"
        return err
    raise AssertionError(f"expected {kind.__name__}")


# ---- the admin page ----

admin = ConsoleServiceClient(
    env("BOOPIE_E2E_CONSOLE"), origin=env("BOOPIE_E2E_CONSOLE_ORIGIN"), headers=GATE
)
show("client:", admin)

anonymous = ConsoleServiceClient(env("BOOPIE_E2E_CONSOLE"))
unsigned = raises(ServiceError, anonymous.get_overview)
assert unsigned.status == 401 and type(unsigned) is ServiceError
assert unsigned.server_message() == "Sign in first."

assert admin.get_proxy_health().body.text() == "proxy: no\naudit writable: yes\n"

overview = admin.get_overview()
show("overview:", overview)
assert "<h1>boopie</h1>" in overview.body.text()

new_page = admin.new_session()
create_fields = form_fields(new_page.body, "/sessions")
assert create_fields.get("csrf"), "the new-session form has a csrf field"
assert "template" not in create_fields
preset = form_fields(new_page.body, "/sessions", {"template": "lab/review"})
assert set(preset) == {"template", "csrf"} and preset["csrf"] != create_fields["csrf"]
created = admin.create_session(
    form={**create_fields, "label": "client e2e", "hours": "1", "service": [SERVICE]}
)
show("created:", created)
match = re.fullmatch(r"/sessions/([0-9a-f]{32})/token", created.location)
assert match, f"unexpected Location {created.location}"
session = match.group(1)

replay = raises(
    Forbidden,
    admin.create_session,
    form={**create_fields, "label": "replayed", "hours": "1", "service": [SERVICE]},
)
assert replay.status == 403

token_page = admin.get_session_token(id=session)
show("token page:", token_page)
found = re.search(r"<code>([0-9a-f]{64})</code>", token_page.body.text())
assert found, "the token page shows the token once"
token = found.group(1)
for printed in (repr(token_page), str(token_page.body), f"{token_page.body}"):
    assert token not in printed, "a printed page holds the token"
token_sha256 = hashlib.sha256(token.encode()).hexdigest()
del token, found

page = admin.get_session(id=session)
granted = admin.grant_session(
    id=session,
    form={**form_fields(page.body, f"/sessions/{session}/grant"), "target": "up", "permission": "approval"},
)
assert granted.location == f"/sessions/{session}"

page = admin.get_session(id=session)
moved = admin.set_session_expiry(
    id=session, form={**form_fields(page.body, f"/sessions/{session}/expiry"), "hours": "2"}
)
assert moved.location == f"/sessions/{session}"

cross_site = ConsoleServiceClient(
    env("BOOPIE_E2E_CONSOLE"), headers=GATE, origin="https://elsewhere.example.com"
)
page = admin.get_session(id=session)
end_fields = form_fields(page.body, f"/sessions/{session}/end")
refused = raises(Forbidden, cross_site.end_session, id=session, form=end_fields)
assert refused.server_message() == "Cross-origin request refused."

ended = admin.end_session(id=session, form=end_fields)
assert ended.location == f"/sessions/{session}"

raises(NotFound, admin.get_session, id="0" * 32)

# ---- the phone page ----

phone = ApprovalServiceClient(
    env("BOOPIE_E2E_PAGE"), origin=env("BOOPIE_E2E_PAGE_ORIGIN"), headers=lambda: GATE
)
assert re.fullmatch(r"relay connected: (yes|no)\naudit writable: yes\n", phone.get_health().body.text())

request = env("BOOPIE_E2E_REQUEST")
assert env("BOOPIE_E2E_DECISION") == "deny", "this script denies; the TypeScript one approves"
request_page = phone.get_request(id=request)
denied = phone.deny_request(id=request, form=form_fields(request_page.body, f"/r/{request}/deny"))
show("denied:", denied)

raises(PageNotFound, phone.get_request, id="nope")

print(
    json.dumps(
        {
            "session": {"id": session, "token_sha256": token_sha256},
            "request": {"location": denied.location},
        }
    )
)
