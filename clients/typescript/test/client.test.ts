import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { Agent, createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, beforeEach, describe, it } from "node:test";
import { inspect, promisify } from "node:util";

import * as approval from "../generated/approval/dist-cjs/index.js";
import * as consoleSdk from "../generated/console/dist-cjs/index.js";
import { ApprovalServiceClient, BadRequest, Forbidden, NotFound } from "../src/approval.ts";
import { ConsoleServiceClient } from "../src/console.ts";
import { Payload, ServiceError, TransportError } from "../src/index.ts";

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
  return [String(err), inspect(err), inspect(err, { showHidden: true }), JSON.stringify(err), (err as Error).stack ?? ""].join("\n");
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
  it("exposes every generated command through a page adapter", () => {
    for (const [sdk, adapter] of [
      [approval, client()], [consoleSdk, new ConsoleServiceClient({ endpoint: base })],
    ] as const) {
      const commands = Object.keys(sdk).filter((key) => key.endsWith("Command") && key !== "$Command");
      assert.ok(commands.length > 0);
      for (const command of commands) {
        const method = command[0]!.toLowerCase() + command.slice(1, -"Command".length);
        assert.equal(typeof Reflect.get(adapter, method), "function", command);
      }
    }
  });

  it("connects directly with environment proxying enabled", async () => {
    let hits = 0;
    const proxy = createServer((_req, res) => res.end("proxy"));
    // Node may forward HTTP requests or use CONNECT. Count both without opening a tunnel.
    proxy.on("connection", () => { hits++; });
    proxy.on("connect", (_req, socket) => socket.destroy());
    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
    const env = { ...process.env, NODE_USE_ENV_PROXY: "1", HTTP_PROXY: url, http_proxy: url, NO_PROXY: "", no_proxy: "" };
    // Bound each child independently: a stalled child also keeps the test runner alive.
    const run = (source: string) => promisify(execFile)(process.execPath, ["--input-type=module", "-e", source], {
      env, timeout: 10_000, killSignal: "SIGKILL",
    });
    try {
      if (process.allowedNodeEnvironmentFlags.has("--use-env-proxy")) {
        // Exercise the same transport as the client, but with Node's global agent.
        await run(`import { get } from "node:http";
          get("${base}", (res) => res.resume())`);
        assert.ok(hits > 0, "control request did not reach the proxy");
        hits = 0;
      }
      await run(`import { ApprovalServiceClient } from "./src/approval.ts";
        await new ApprovalServiceClient({ endpoint: "${base}", headers: { authorization: "Bearer canary" } }).getIndex()`);
      assert.equal(hits, 0);
      assert.equal(seen.at(-1)?.headers.authorization, "Bearer canary");
    } finally {
      proxy.close();
    }
  });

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
    for (const id of ["", ".", ".."]) await assert.rejects(c.getRequest({ id }), TypeError);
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
    assert.equal(err.message, "GetIndex failed: unexpected redirect (HTTP 302)");
    assert.equal(seen.length, 1, "the redirect was not followed");
  });

  it("maps a modeled error by status and reads the page's message", async () => {
    reply = html(404, "<!doctype html><title>Refused</title><body><p>Unknown &amp; gone.</p></body>");
    await assert.rejects(client().getRequest({ id: "x" }), (err: unknown) => {
      assert.ok(err instanceof NotFound);
      assert.equal(err.name, "NotFound");
      assert.equal(err.status, 404);
      assert.equal(err.operation, "GetRequest");
      assert.equal(err.message, "GetRequest failed: NotFound (HTTP 404)");
      assert.equal(err.serverMessage(), "Unknown & gone.");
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
      assert.equal(err.serverMessage(), "typed");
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
      assert.equal(err.serverMessage().length, 200);
      assert.ok(!/[\u0000-\u001f]/.test(err.serverMessage()));
      return true;
    });
  });

  it("only accepts a single root-relative 303 to a modeled GET of this service", async () => {
    const admin = new ConsoleServiceClient({ endpoint: `${base}/gate` });
    const post = () => admin.endSession({ id: "abc", form: {} });
    for (const location of [undefined, "https://login.example.com/", `${base}/`, "//login.example.com/",
      "/oauth2/start?rd=%2F", "/elsewhere", "/r/x", `/login/${GATE}`, "/sessions/", "/sessions/..",
      "/sessions/%2e", "/sessions/a\\b", "/sessions/a#x", "/sessions/a\tb", "/sessions/é",
      "/sessions/" + "x".repeat(2048), ["/", "/login"]]) {
      reply = (res) => {
        if (location) res.setHeader("location", location);
        res.writeHead(303).end();
      };
      await assert.rejects(post(), (err: unknown) => {
        assert.ok(err instanceof ServiceError);
        assert.equal(err.message, "EndSession failed: unexpected redirect (HTTP 303)");
        assert.ok(!printed(err).includes(GATE));
        return true;
      });
    }
    for (const location of ["/", "/sessions/abc/token", "/gate/sessions/abc", `/sessions/${GATE}`]) {
      reply = html(303, "", { location });
      const out = await post();
      assert.equal(out.location, location);
      assert.ok(!printed(out).includes(GATE));
    }
  });

  it("refuses a response over the limit", async () => {
    reply = html(200, "x".repeat(2048), { "content-length": "2048" });
    await assert.rejects(client({ maxResponseBytes: 1024 }).getIndex(), /response too large/);
    reply = (res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("x".repeat(800));
      res.end("x".repeat(800));
    };
    await assert.rejects(client({ maxResponseBytes: 1024 }).getIndex(), /response too large/);
  });

  it("times out", async () => {
    reply = (res) => { res.write("partial"); setTimeout(() => res.end(), 500); };
    await assert.rejects(client({ timeoutMs: 50 }).getIndex(), /timed out/);
  });

  it("reports a refused connection as a TransportError", async () => {
    const closed = createServer();
    await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
    const port = (closed.address() as AddressInfo).port;
    await new Promise<void>((resolve) => closed.close(() => resolve()));
    await assert.rejects(client({ endpoint: `http://127.0.0.1:${port}` }).getIndex(), (err: unknown) => {
      assert.ok(err instanceof TransportError);
      assert.equal(err.code, "ECONNREFUSED");
      assert.ok(!printed(err).includes(GATE));
      return true;
    });
  });
});

describe("secrets stay out of output", () => {
  it("discards agent errors, invalid header values and abort reasons", async () => {
    const agent = new Agent();
    agent.createConnection = () => { throw Object.assign(new Error(GATE), { code: GATE }); };
    for (const [call, code] of [
      [() => client({ agent }).getIndex(), "REQUEST_FAILED"],
      [() => client({ headers: { authorization: `${GATE}\ninvalid` } }).getIndex(), "REQUEST_FAILED"],
      [() => client().getIndex({}, { signal: AbortSignal.abort(new Error(GATE)) }), "ABORT_ERR"],
    ] as const) {
      await assert.rejects(call(), (err: unknown) => {
        assert.ok(err instanceof TransportError);
        assert.equal(err.code, code);
        assert.equal(err.cause, undefined);
        assert.ok(!printed(err).includes(GATE));
        return true;
      });
    }
  });

  it("only exposes reflected text on explicit access", async () => {
    for (const [type, body] of [
      ["text/html", `<p>${GATE}</p>`], ["text/html", `<title>${GATE}</title>`],
      ["application/json", JSON.stringify({ message: GATE })], ["text/plain", GATE],
    ] as const) {
      reply = html(401, body, { "content-type": type });
      await assert.rejects(client().getIndex(), (err: unknown) => {
        assert.ok(err instanceof ServiceError);
        assert.equal(err.serverMessage(), GATE);
        assert.ok(!printed(err).includes(GATE));
        return true;
      });
    }
    for (const type of [`TEXT/PLAIN; charset=iso-8859-1; extra=${GATE}`, `text/${GATE}; charset=iso-8859-1`]) {
      reply = (res) => res.writeHead(200, { "content-type": type }).end(Buffer.from([0xe9]));
      const out = await client().getIndex();
      assert.equal(out.body.text(), "é");
      assert.ok(!printed(out.body).includes(GATE));
    }
  });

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
    assert.equal(err.serverMessage(), "Refused.");
  });

  it("prints a page as its type and size, never its content", async () => {
    const token = "ab".repeat(32);
    reply = html(200, `<p><code>${token}</code></p>`);
    const out = await new ConsoleServiceClient({ endpoint: base }).getSessionToken({ id: "0".repeat(32) });
    for (const shown of [inspect(out), JSON.stringify(out), String(out.body), `${out.body}`, inspect(out, { showHidden: true })]) {
      assert.ok(!shown.includes(token), shown);
    }
    assert.match(String(out.body), /^\[Payload text\/html, \d+ bytes\]$/);
    assert.ok(out.body.text().includes(token));
  });

  it("keeps a machine key out of printed output, errors and debug logs", async () => {
    const key = `machine-${Math.random().toString(16).slice(2)}`;
    const admin = new ConsoleServiceClient({ endpoint: base, headers: { authorization: `Bearer ${GATE}` } });
    const logs: string[] = [];
    const capture = (...args: unknown[]) => { logs.push(args.map(String).join(" ")); };
    const debug = console.debug, info = console.info, warn = console.warn, error = console.error, log = console.log;
    console.debug = capture; console.info = capture; console.warn = capture; console.error = capture; console.log = capture;
    try {
      reply = html(200, `<p>Machine created.</p><p><code>${key}</code></p>`);
      const out = await admin.createMachine({ form: { csrf: CSRF, label: "trial" } });
      assert.ok(out.body.text().includes(key));
      for (const shown of [inspect(out), JSON.stringify(out), String(out.body), `${out.body}`, inspect(out, { showHidden: true, depth: 5 })]) {
        assert.ok(!shown.includes(key), shown);
      }
      reply = html(403, `<p>Refused.</p><p>${key}</p>`);
      const err = await admin.createMachine({ form: { csrf: CSRF, label: "trial" } }).catch((e: unknown) => e);
      assert.ok(err instanceof ServiceError);
      assert.ok(!printed(err).includes(key));
      assert.equal(err.serverMessage(), "Refused.");
    } finally {
      console.debug = debug; console.info = info; console.warn = warn; console.error = error; console.log = log;
    }
    assert.ok(!logs.join("\n").includes(key), logs.join("\n"));
  });

  it("keeps a secret-change value out of printed output, errors and debug logs", async () => {
    const secret = `secret-${Math.random().toString(16).slice(2)}`;
    const admin = new ConsoleServiceClient({ endpoint: base, headers: { authorization: `Bearer ${GATE}` } });
    const logs: string[] = [];
    const capture = (...args: unknown[]) => { logs.push(args.map(String).join(" ")); };
    const debug = console.debug, info = console.info, warn = console.warn, error = console.error, log = console.log;
    console.debug = capture; console.info = capture; console.warn = capture; console.error = capture; console.log = capture;
    try {
      reply = html(303, "", { location: "/" });
      const out = await admin.changeSecret({ form: { csrf: CSRF, value: secret } });
      assert.equal(out.location, "/");
      assert.ok(seen[0]!.body.includes(secret), "the form carries the secret value");
      for (const shown of [inspect(out), JSON.stringify(out), String(out.body), inspect(out, { showHidden: true, depth: 5 })]) {
        assert.ok(!shown.includes(secret), shown);
      }
      reply = html(400, `<p>Bad request.</p><p>${secret}</p>`);
      const err = await admin.changeSecret({ form: { csrf: CSRF, value: secret } }).catch((e: unknown) => e);
      assert.ok(err instanceof ServiceError);
      assert.ok(!printed(err).includes(secret));
      assert.ok(!printed(err).includes(CSRF));
    } finally {
      console.debug = debug; console.info = info; console.warn = warn; console.error = error; console.log = log;
    }
    assert.ok(!logs.join("\n").includes(secret), logs.join("\n"));
  });

  it("refuses a credential in the endpoint URL", () => {
    assert.throws(() => new ApprovalServiceClient({ endpoint: `https://user:${GATE}@approvals.example.com` }), (err: unknown) => {
      assert.ok(err instanceof TypeError);
      assert.ok(!printed(err).includes(GATE));
      return true;
    });
  });
});

describe("generated OAuth bindings", () => {
  it("distinguishes a POST returning a page from a GET returning a validated 303", async () => {
    const admin = new ConsoleServiceClient({ endpoint: base });
    reply = html(303, "", { location: "/oauth" });
    await assert.rejects(admin.connectOauthApp({ id: "app", form: {} }), ServiceError);
    const consent = await admin.finishOauthConsent({ name: "app", code: GATE });
    assert.equal(consent.location, "/oauth");
    assert.ok(!printed(consent).includes(GATE));
    assert.equal(seen.length, 2);
  });

  it("encodes consent parameters and never prints them or retries a failure", async () => {
    const admin = new ConsoleServiceClient({ endpoint: `${base}/base` });
    reply = html(500, `<p>${GATE}</p>`);
    await assert.rejects(admin.finishOauthConsent({ name: "app", state: "a&b", code: GATE }), (err: unknown) => {
      assert.ok(err instanceof ServiceError);
      assert.ok(!printed(err).includes(GATE));
      return true;
    });
    assert.equal(seen.length, 1);
    assert.equal(seen[0]!.url, `/base/oauth/app/callback?code=${GATE}&state=a%26b`);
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
