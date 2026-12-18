// Drives the real phone page and admin page with the generated clients.
//
// Run by `cargo test --test clients -- --ignored`, which serves both pages on
// loopback behind a stand-in login gate and passes their URLs in the
// environment. The last line of stdout is a JSON report. The Rust side checks
// that nothing printed here holds the gate credential or a session token, so
// this script prints its errors, clients and pages on purpose.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { inspect } from "node:util";

import { ApprovalServiceClient, NotFound as PageNotFound } from "../src/approval.ts";
import { ConsoleServiceClient, Forbidden, NotFound } from "../src/console.ts";
import { formFields, ServiceError } from "../src/index.ts";

function env(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set; run this through cargo test --test clients -- --ignored`);
  }
  return value;
}

const gate = { authorization: `Bearer ${env("BOOPIE_E2E_GATE")}` };
const service = env("BOOPIE_E2E_SERVICE");

function show(label: string, value: unknown): void {
  console.log(label, inspect(value), String(value), JSON.stringify(value) ?? "");
}

async function rejects<T extends ServiceError>(promise: Promise<unknown>, type: new (...args: never[]) => T): Promise<T> {
  try {
    await promise;
  } catch (err) {
    show("expected error:", err);
    if (err instanceof Error) {
      console.log(err.stack);
    }
    assert.ok(err instanceof type, `expected ${type.name}, got ${String(err)}`);
    return err;
  }
  throw new Error(`expected ${type.name}`);
}

// ---- the admin page ----

const admin = new ConsoleServiceClient({
  endpoint: env("BOOPIE_E2E_CONSOLE"),
  origin: env("BOOPIE_E2E_CONSOLE_ORIGIN"),
  headers: gate,
});
show("client:", admin);

const anonymous = new ConsoleServiceClient({ endpoint: env("BOOPIE_E2E_CONSOLE") });
const unsigned = await rejects(anonymous.getOverview(), ServiceError);
assert.equal(unsigned.status, 401);
assert.equal(unsigned.name, "ServiceError");
assert.equal(unsigned.serverMessage(), "Sign in first.");

const health = await admin.getProxyHealth();
assert.equal(health.body.text(), "proxy: no\naudit writable: yes\n");

const overview = await admin.getOverview();
show("overview:", overview);
assert.match(overview.body.text(), /<h1>boopie<\/h1>/);

const newPage = await admin.newSession();
const createFields = formFields(newPage.body, "/sessions");
assert.ok(createFields["csrf"], "the new-session form has a csrf field");
assert.ok(!("template" in createFields));
const preset = formFields(newPage.body, "/sessions", { template: "lab/review" });
assert.deepEqual(Object.keys(preset).sort(), ["csrf", "template"]);
assert.ok(preset["csrf"] !== createFields["csrf"]);
const created = await admin.createSession({
  form: { ...createFields, label: "client e2e", hours: "1", service: [service] },
});
show("created:", created);
const match = /^\/sessions\/([0-9a-f]{32})\/token$/.exec(created.location);
assert.ok(match, `unexpected Location ${created.location}`);
const id = match[1] as string;

const replay = await rejects(
  admin.createSession({ form: { ...createFields, label: "replayed", hours: "1", service: [service] } }),
  Forbidden,
);
assert.equal(replay.status, 403);

const tokenPage = await admin.getSessionToken({ id });
show("token page:", tokenPage);
const token = /<code>([0-9a-f]{64})<\/code>/.exec(tokenPage.body.text())?.[1];
assert.ok(token, "the token page shows the token once");
for (const printed of [inspect(tokenPage), String(tokenPage.body), JSON.stringify(tokenPage)]) {
  assert.ok(!printed.includes(token), "a printed page holds the token");
}
const tokenSha256 = createHash("sha256").update(token).digest("hex");

const sessionPage = await admin.getSession({ id });
const granted = await admin.grantSession({
  id,
  form: { ...formFields(sessionPage.body, `/sessions/${id}/grant`), target: "up", permission: "approval" },
});
assert.equal(granted.location, `/sessions/${id}`);

const afterGrant = await admin.getSession({ id });
const moved = await admin.setSessionExpiry({
  id,
  form: { ...formFields(afterGrant.body, `/sessions/${id}/expiry`), hours: "2" },
});
assert.equal(moved.location, `/sessions/${id}`);

const crossSite = new ConsoleServiceClient({
  endpoint: env("BOOPIE_E2E_CONSOLE"),
  headers: gate,
  origin: "https://elsewhere.example.com",
});
const beforeEnd = await admin.getSession({ id });
const endFields = formFields(beforeEnd.body, `/sessions/${id}/end`);
const refused = await rejects(crossSite.endSession({ id, form: endFields }), Forbidden);
assert.equal(refused.serverMessage(), "Cross-origin request refused.");

const ended = await admin.endSession({ id, form: endFields });
assert.equal(ended.location, `/sessions/${id}`);

await rejects(admin.getSession({ id: "0".repeat(32) }), NotFound);

// ---- the phone page ----

const page = new ApprovalServiceClient({
  endpoint: env("BOOPIE_E2E_PAGE"),
  origin: env("BOOPIE_E2E_PAGE_ORIGIN"),
  headers: () => gate,
});
const pageHealth = await page.getHealth();
assert.match(pageHealth.body.text(), /^relay connected: (yes|no)\naudit writable: yes\n$/);

const request = env("BOOPIE_E2E_REQUEST");
const requestPage = await page.getRequest({ id: request });
const decision = env("BOOPIE_E2E_DECISION");
assert.ok(decision === "approve", "this script approves; the Python one denies");
const approved = await page.approveRequest({
  id: request,
  form: { ...formFields(requestPage.body, `/r/${request}/approve`), mode: "once" },
});
show("approved:", approved);

await rejects(page.getRequest({ id: "nope" }), PageNotFound);

console.log(
  JSON.stringify({
    session: { id, token_sha256: tokenSha256 },
    request: { location: approved.location },
  }),
);
