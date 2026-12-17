import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, beforeEach, describe, it } from "node:test";
import { inspect } from "node:util";

import { ApprovalServiceClient, BadRequest, Forbidden, NotFound } from "../src/approval.ts";
import { ConsoleServiceClient } from "../src/console.ts";
import { Payload, ServiceError, TransportError } from "../src/index.ts";
import { ClientBase, type Operation } from "../src/runtime.ts";

// Generated per run; stands in for a login-gate credential.
const GATE = `gate-${Math.random().toString(16).slice(2)}`;
const CSRF = `csrf-${Math.random().toString(16).slice(2)}`;

interface Seen {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: string;
}

type Reply = (res: ServerResponse) => void;

let seen: Seen[] = [];
let reply: Reply = (res) => res.end();
let base = "";
const server = createServer((req, res) => {
  const chunks: Buffer[] = [];
  req.on("data", (c: Buffer) => chunks.push(c));
  req.on("end", () => {
    seen.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString() });
    reply(res);
  });
});

function html(status: number, body: string, headers: Record<string, string> = {}): Reply {
  return (res) => {
    res.writeHead(status, { "content-type": "text/html; charset=utf-8", ...headers });
    res.end(body);
  };
}

function client(options: Partial<ConstructorParameters<typeof ApprovalServiceClient>[0]> = {}): ApprovalServiceClient {
  return new ApprovalServiceClient({ endpoint: `${base}/gate/`, headers: { authorization: `Bearer ${GATE}` }, ...options });
}

/** Everything a careless caller might print about an error. */
function printed(err: unknown): string {
  return [String(err), inspect(err), JSON.stringify(err), (err as Error).stack ?? ""].join("\n");
}

before(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(() => {
  server.close();
});

beforeEach(() => {
  seen = [];
  reply = (res) => res.end();
});

describe("requests", () => {
  it("sends a GET with the label encoded, the gate headers and no Origin", async () => {
    reply = html(200, "<!doctype html><p>request</p>");
    const out = await client().getRequest({ id: "a b/c?d#e!'()*" });
    assert.equal(seen.length, 1);
    const req = seen[0]!;
    assert.equal(req.method, "GET");
    assert.equal(req.url, "/gate/r/a%20b%2Fc%3Fd%23e%21%27%28%29%2A");
    assert.equal(req.headers["authorization"], `Bearer ${GATE}`);
    assert.equal(req.headers["origin"], undefined);
    assert.equal(req.headers["sec-fetch-site"], undefined);
    assert.match(String(req.headers["user-agent"]), /^boopie-client-ts\//);
    assert.ok(out.body instanceof Payload);
    assert.equal(out.body.text(), "<!doctype html><p>request</p>");
    assert.ok(Object.isFrozen(out));
  });

  it("posts a form as urlencoded with Origin and Sec-Fetch-Site, and keeps a repeated field", async () => {
    reply = html(303, "<p>Redirecting</p>", { location: "/sessions/abc" });
    const admin = new ConsoleServiceClient({ endpoint: base, headers: { origin: "https://spoof.example.com" } });
    const out = await admin.createSession({ form: { csrf: CSRF, label: "a b&c", service: ["lab/up", "lab/down"] } });
    const req = seen[0]!;
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/sessions");
    assert.equal(req.headers["content-type"], "application/x-www-form-urlencoded");
    assert.equal(req.headers["origin"], new URL(base).origin, "a header cannot replace the Origin");
    assert.equal(req.headers["sec-fetch-site"], "same-origin");
    assert.deepEqual(
      [...new URLSearchParams(req.body)],
      [["csrf", CSRF], ["label", "a b&c"], ["service", "lab/up"], ["service", "lab/down"]],
    );
    assert.equal(out.location, "/sessions/abc");
  });

  it("takes form fields as pairs, URLSearchParams, a string or bytes", async () => {
    reply = html(303, "", { location: "/" });
    const c = client();
    await c.denyListAdd({ form: [["csrf", CSRF], ["fp", "x"]] });
    await c.denyListAdd({ form: new URLSearchParams({ csrf: CSRF }) });
    await c.denyListAdd({ form: "csrf=raw" });
    await c.denyListAdd({ form: new TextEncoder().encode("csrf=bytes") });
    assert.deepEqual(
      seen.map((s) => s.body),
      [`csrf=${CSRF}&fp=x`, `csrf=${CSRF}`, "csrf=raw", "csrf=bytes"],
    );
  });

  it("sends the configured Origin", async () => {
    reply = html(303, "", { location: "/" });
    await client({ origin: "https://approvals.example.com" }).revokeWindow({ form: { csrf: CSRF } });
    assert.equal(seen[0]!.headers["origin"], "https://approvals.example.com");
  });

  it("calls a header function on every request", async () => {
    reply = html(200, "ok");
    let n = 0;
    const c = client({ headers: async () => ({ authorization: `Bearer ${GATE}-${++n}` }) });
    await c.getIndex();
    await c.getIndex();
    assert.deepEqual(
      seen.map((s) => s.headers["authorization"]),
      [`Bearer ${GATE}-1`, `Bearer ${GATE}-2`],
    );
  });

  it("checks required members before sending", async () => {
    const c = client();
    await assert.rejects(c.getRequest({ id: "" }), TypeError);
    await assert.rejects(c.approveRequest({ id: "x" } as never), /form is required/);
    assert.equal(seen.length, 0);
  });
});

describe("responses", () => {
  it("does not follow a redirect", async () => {
    reply = html(302, "<p>Sign in</p>", { location: `${base}/login?next=%2F` });
    const err = await client()
      .getIndex()
      .then(
        () => assert.fail("resolved"),
        (e: unknown) => e,
      );
    assert.ok(err instanceof ServiceError);
    assert.equal(err.status, 302);
    assert.match(err.message, /unexpected redirect; a login gate may want a sign-in/);
    assert.equal(seen.length, 1, "the redirect was not followed");
  });

  it("maps a modeled error by status and reads the page's message", async () => {
    reply = html(404, "<!doctype html><title>Refused</title><body><p>Unknown &amp; gone.</p></body>");
    await assert.rejects(client().getRequest({ id: "x" }), (err: unknown) => {
      assert.ok(err instanceof NotFound);
      assert.equal(err.name, "NotFound");
      assert.equal(err.status, 404);
      assert.equal(err.operation, "GetRequest");
      assert.equal(err.serverMessage, "Unknown & gone.");
      return true;
    });
  });

  it("prefers the error type header, and reads a JSON message", async () => {
    reply = (res) => {
      res.writeHead(400, { "content-type": "application/json", "x-amzn-errortype": "com.smangings.boopie#Forbidden:http://x" });
      res.end(JSON.stringify({ message: "typed" }));
    };
    await assert.rejects(client().approveRequest({ id: "x", form: {} }), (err: unknown) => {
      assert.ok(err instanceof Forbidden);
      assert.equal(err.serverMessage, "typed");
      return true;
    });
  });

  it("gives a status no modeled error claims as a plain ServiceError", async () => {
    reply = html(401, "<p>Sign in first.</p>");
    await assert.rejects(client().getRequest({ id: "x" }), (err: unknown) => {
      assert.ok(err instanceof ServiceError);
      assert.ok(!(err instanceof NotFound));
      assert.equal(err.name, "ServiceError");
      assert.equal(err.status, 401);
      return true;
    });
    reply = html(400, "<p>Bad request.</p>");
    await assert.rejects(client().getIndex(), (err: unknown) => err instanceof ServiceError && !(err instanceof BadRequest));
  });

  it("caps the server message and drops control characters", async () => {
    reply = html(400, `<p>${"x".repeat(300)}\u0007\n</p>`);
    await assert.rejects(client().approveRequest({ id: "x", form: {} }), (err: unknown) => {
      assert.ok(err instanceof BadRequest);
      assert.equal(err.serverMessage.length, 200);
      assert.ok(!/[\u0000-\u001f]/.test(err.serverMessage));
      return true;
    });
  });

  it("fails when a required output header is missing", async () => {
    reply = html(303, "");
    await assert.rejects(client().denyListAdd({ form: {} }), (err: unknown) => {
      assert.ok(err instanceof TransportError);
      assert.match(err.message, /no Location header/);
      return true;
    });
  });

  it("refuses a response over the limit", async () => {
    reply = html(200, "x".repeat(2048));
    await assert.rejects(client({ maxResponseBytes: 1024 }).getIndex(), /larger than 1024 bytes/);
    reply = (res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("x".repeat(800));
      res.end("x".repeat(800));
    };
    await assert.rejects(client({ maxResponseBytes: 1024 }).getIndex(), TransportError);
  });

  it("times out", async () => {
    reply = (res) => setTimeout(() => res.end(), 500);
    await assert.rejects(client({ timeoutMs: 50 }).getIndex(), /timed out after 50 ms/);
  });

  it("reports a refused connection as a TransportError", async () => {
    const closed = createServer();
    await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
    const port = (closed.address() as AddressInfo).port;
    await new Promise<void>((resolve) => closed.close(() => resolve()));
    await assert.rejects(client({ endpoint: `http://127.0.0.1:${port}` }).getIndex(), (err: unknown) => {
      assert.ok(err instanceof TransportError);
      assert.ok(!printed(err).includes(GATE));
      return true;
    });
  });
});

describe("secrets stay out of output", () => {
  it("never prints the gate credential or the form", async () => {
    const c = client();
    for (const shown of [inspect(c), JSON.stringify(c), String(c), inspect(c, { showHidden: true, depth: 5 })]) {
      assert.ok(!shown.includes(GATE), shown);
    }
    reply = html(403, `<p>Refused.</p><p>${GATE}</p>`);
    const err = await c.approveRequest({ id: "x", form: { csrf: CSRF } }).catch((e: unknown) => e);
    assert.ok(err instanceof Forbidden);
    assert.ok(!printed(err).includes(GATE));
    assert.ok(!printed(err).includes(CSRF));
    assert.equal(err.serverMessage, "Refused.");
  });

  it("prints a page as its type and size, never its content", async () => {
    const token = "ab".repeat(32);
    reply = html(200, `<p><code>${token}</code></p>`);
    const out = await new ConsoleServiceClient({ endpoint: base }).getSessionToken({ id: "0".repeat(32) });
    for (const shown of [inspect(out), JSON.stringify(out), String(out.body), `${out.body}`, inspect(out, { showHidden: true })]) {
      assert.ok(!shown.includes(token), shown);
    }
    assert.match(String(out.body), /^\[Payload text\/html; charset=utf-8, \d+ bytes\]$/);
    assert.ok(out.body.text().includes(token));
  });

  it("refuses a credential in the endpoint URL", () => {
    assert.throws(() => new ApprovalServiceClient({ endpoint: `https://user:${GATE}@approvals.example.com` }), (err: unknown) => {
      assert.ok(err instanceof TypeError);
      assert.ok(!printed(err).includes(GATE));
      return true;
    });
  });
});

describe("bindings the models do not use yet", () => {
  const GetThing: Operation = {
    name: "GetThing",
    method: "GET",
    path: ["/things/", { label: "id", greedy: false }, "/", { label: "rest", greedy: true }],
    query: [["fixed", "1"], ["flag", ""]],
    code: 200,
    input: [
      { kind: "query", member: "q", name: "q", required: false },
      { kind: "header", member: "trace", name: "X-Trace", required: false },
    ],
    output: [
      { kind: "header", member: "etag", name: "ETag", required: false },
      { kind: "payload", member: "text", required: true },
    ],
    errors: [],
  };

  class Things extends ClientBase {
    getThing(input: object): Promise<{ etag?: string; text: Payload }> {
      return this.send(GetThing, input);
    }
  }

  it("sends query and header members and a greedy label, and reads an optional header", async () => {
    reply = (res) => {
      res.writeHead(200, { etag: '"v1"', "content-type": "text/plain" });
      res.end("hello");
    };
    const things = new Things({ endpoint: `${base}/base` });
    const out = await things.getThing({ id: "a b", rest: "x/y z", q: "1&2", trace: "t-1" });
    assert.equal(seen[0]!.url, "/base/things/a%20b/x/y%20z?fixed=1&flag&q=1%262");
    assert.equal(seen[0]!.headers["x-trace"], "t-1");
    assert.equal(out.etag, '"v1"');
    assert.equal(out.text.text(), "hello");

    reply = (res) => res.end("no etag");
    const bare = await things.getThing({ id: "a", rest: "b" });
    assert.equal(bare.etag, undefined);
    assert.ok(!seen[1]!.url.includes("q="));
  });
});

describe("options", () => {
  it("keeps a path prefix and rejects a query, a fragment or a bad origin", () => {
    assert.equal(new ApprovalServiceClient({ endpoint: "https://example.com/approvals///" }).endpoint, "https://example.com/approvals");
    assert.throws(() => new ApprovalServiceClient({ endpoint: "https://example.com/?a=1" }), /query or fragment/);
    assert.throws(() => new ApprovalServiceClient({ endpoint: "ftp://example.com" }), /http or https/);
    assert.throws(() => new ApprovalServiceClient({ endpoint: "https://example.com", origin: "https://example.com/x" }), /no path/);
    assert.throws(() => new ApprovalServiceClient({ endpoint: "https://example.com", timeoutMs: 0 }), /positive/);
  });
});
