/**
 * Runtime for the generated boopie clients.
 *
 * The official Smithy clients serialize requests and deserialize successful
 * outputs. The page adapter supplies form encoding, a direct capped HTTP
 * handler, redirect validation, HTML errors and safe-to-print results.
 *
 * What it guarantees:
 * - Redirects are never followed. A `303` is the result of a form POST, and its
 *   `Location` is part of the output.
 * - Every state-changing request carries `Origin` (the endpoint's origin unless
 *   set) and `Sec-Fetch-Site: same-origin`, which the pages require.
 * - The headers you pass (a login-gate credential, say) are kept in a private
 *   field. They are never put in an error, and a client prints as its endpoint.
 * - A response body is a `Payload`. It prints as its type and size; only
 *   `text()` or `bytes()` give the content, so logging a response never prints a
 *   page that holds a session token.
 * - Errors print fixed messages. Only serverMessage() returns untrusted text.
 */

import * as http from "node:http";
import * as https from "node:https";
import type { Client, Command, SmithyResolvedConfiguration } from "@smithy/core/client";
import { buildQueryString, HttpResponse, type HttpRequest } from "@smithy/core/protocols";
import type { HttpHandlerOptions, MetadataBearer, StaticOperationSchema } from "@smithy/types";

export const VERSION = "0.1.0";

const INSPECT = Symbol.for("nodejs.util.inspect.custom");
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_MESSAGE = 200;

export type HeaderMap = Readonly<Record<string, string>>;

/** Headers for every request, or a function that returns them per request. */
export type HeaderSource = HeaderMap | Headers | (() => HeaderMap | Headers | Promise<HeaderMap | Headers>);

export interface ClientOptions {
  /**
   * Base URL of the page as your login gate serves it, for example
   * `https://approvals.example.com`. A path prefix is kept. It must not carry a
   * user name or password: pass the gate's credential in `headers`.
   */
  readonly endpoint: string | URL;
  /** Sent on every request, such as the login gate's `Authorization`. Never printed. */
  readonly headers?: HeaderSource;
  /**
   * `Origin` for state-changing requests. Defaults to the endpoint's origin. It
   * must equal the server's configured origin exactly.
   */
  readonly origin?: string;
  /** Trusted agent for the endpoint protocol, e.g. for a custom CA or explicit proxy. */
  readonly agent?: http.Agent;
  /** Per request, headers through body. Defaults to 30 seconds. */
  readonly timeoutMs?: number;
  /** A larger response body is refused. Defaults to 1 MiB. */
  readonly maxResponseBytes?: number;
}

export interface CallOptions {
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
}

/**
 * Form fields. A record may repeat a name with an array, as the session forms
 * do for `service`. A string or bytes are sent as given, already encoded.
 */
export type FormInput =
  | string
  | Uint8Array
  | URLSearchParams
  | Readonly<Record<string, string | readonly string[]>>
  | readonly (readonly [string, string])[];

type PageInput<I> = { [K in keyof I]: K extends "form" ? FormInput : Exclude<I[K], undefined> };
type PageOutput<O> = Readonly<{ body: Payload } & (O extends { location: unknown } ? { location: string } : {})>;
type PageArgs<I> = {} extends I
  ? [input?: PageInput<I>, options?: CallOptions]
  : [input: PageInput<I>, options?: CallOptions];
type ErrorClass = typeof ServiceError;

// Use the generated operation schemas as the redirect allowlist, not arbitrary same-origin URLs.
export function pageRoutes(service: object): string[][] {
  const routes: string[][] = [];
  for (const schema of Object.values(service)) {
    if (!Array.isArray(schema) || schema[0] !== 9) continue;
    const [method, path, code] = schema[3].http;
    if (method === "GET" && code === 200) routes.push(path.slice(1).split("/"));
  }
  return routes;
}

// ---- results and errors ----

/** A response body. Prints as its content type and size, never its content. */
export class Payload {
  readonly contentType: string;
  readonly #bytes: Uint8Array;
  readonly #charset: string;

  constructor(bytes: Uint8Array, contentType: string) {
    this.#bytes = new Uint8Array(bytes);
    this.#charset = charset(contentType);
    // Even a syntactically valid subtype can contain a reflected secret.
    const media = contentType.split(";", 1)[0]!.trim().toLowerCase();
    this.contentType = ["text/html", "text/plain", "application/json", "application/octet-stream"].includes(media) ? media : "";
  }

  get size(): number {
    return this.#bytes.byteLength;
  }

  /** A copy of the body. */
  bytes(): Uint8Array {
    return this.#bytes.slice();
  }

  /** The body decoded with its charset, UTF-8 by default. */
  text(): string {
    return decode(this.#bytes, this.#charset);
  }

  toString(): string {
    return `[Payload ${this.contentType || "(no content type)"}, ${this.size} bytes]`;
  }

  toJSON(): { contentType: string; size: number } {
    return { contentType: this.contentType, size: this.size };
  }

  [INSPECT](): string {
    return this.toString();
  }
}

export interface ServiceErrorInit {
  readonly operation: string;
  readonly status: number;
  readonly serverMessage: string;
}

/**
 * The server answered with a status other than the operation's. Modeled errors
 * are subclasses, one per error shape (`NotFound`, `Forbidden`, ...). A status
 * no modeled error claims, such as a login gate's 401, is a plain `ServiceError`.
 */
export class ServiceError extends Error {
  static readonly errorName: string = "ServiceError";
  static readonly httpStatus: number = 0;

  readonly operation: string;
  readonly status: number;
  readonly #serverMessage: string;
  readonly fault: "client" | "server";

  constructor(init: ServiceErrorInit) {
    const name = new.target.errorName;
    const reason = init.status >= 300 && init.status < 400 ? "unexpected redirect" : name;
    super(`${init.operation} failed: ${reason} (HTTP ${init.status})`);
    this.name = name;
    this.operation = init.operation;
    this.status = init.status;
    this.#serverMessage = init.serverMessage;
    this.fault = init.status >= 500 ? "server" : "client";
  }

  /** Untrusted server text, up to 200 characters. Can contain credentials; do not log. */
  serverMessage(): string {
    return this.#serverMessage;
  }
}

// The login gate removes Smithy's error discriminator and replaces JSON with HTML.
export class BadRequest extends ServiceError {
  static override readonly errorName = "BadRequest";
  static override readonly httpStatus = 400;
}
export class Forbidden extends ServiceError {
  static override readonly errorName = "Forbidden";
  static override readonly httpStatus = 403;
}
export class NotFound extends ServiceError {
  static override readonly errorName = "NotFound";
  static override readonly httpStatus = 404;
}
export class InternalError extends ServiceError {
  static override readonly errorName = "InternalError";
  static override readonly httpStatus = 500;
}

const FAILURES = {
  ETIMEDOUT: "timed out",
  ABORT_ERR: "aborted",
  ECONNREFUSED: "connection refused",
  ENOTFOUND: "host not found",
  ECONNRESET: "connection reset",
  TLS_ERROR: "TLS verification failed",
  INVALID_RESPONSE: "malformed response",
  RESPONSE_TOO_LARGE: "response too large",
  REQUEST_FAILED: "request failed",
} as const;
type Failure = keyof typeof FAILURES;

/** No usable response. Never retain the original error, which may contain headers. */
export class TransportError extends Error {
  readonly operation: string;
  readonly code: Failure;

  constructor(operation: string, code: Failure) {
    super(`${operation}: ${FAILURES[code]}`);
    this.name = "TransportError";
    this.operation = operation;
    this.code = code;
  }
}

function failure(err: unknown): Failure {
  const code = (err as NodeJS.ErrnoException | null)?.code;
  if (typeof code !== "string") return "REQUEST_FAILED";
  if (Object.hasOwn(FAILURES, code)) return code as Failure;
  if (code.startsWith("HPE_") || code === "ERR_STREAM_PREMATURE_CLOSE") return "INVALID_RESPONSE";
  if (/^(ERR_TLS_CERT_|CERT_|DEPTH_ZERO_|SELF_SIGNED_|UNABLE_TO_VERIFY_|UNABLE_TO_GET_ISSUER_)/.test(code)) {
    return "TLS_ERROR";
  }
  return "REQUEST_FAILED";
}

// ---- the client ----

export abstract class ClientBase<SI extends object, SO extends MetadataBearer, C extends SmithyResolvedConfiguration<HttpHandlerOptions>> {
  /** The endpoint without a trailing slash. Holds no credential. */
  readonly endpoint: string;
  /** The `Origin` sent on state-changing requests. */
  readonly origin: string;
  readonly #basePath: string;
  readonly #urlOrigin: string;
  readonly #headers: HeaderSource | undefined;
  readonly #agent: http.Agent;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;

  protected abstract readonly routes: string[][];
  protected abstract readonly sdk: new (config: {
    endpoint: string;
    maxAttempts: number;
    requestHandler: { handle(request: HttpRequest): Promise<{ response: HttpResponse }> };
  }) => Client<HttpHandlerOptions, SI, SO, C>;

  constructor(options: ClientOptions) {
    let url: URL;
    try {
      url = new URL(String(options.endpoint));
    } catch {
      throw new TypeError("endpoint is not a URL");
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new TypeError("endpoint must be an http or https URL");
    }
    if (url.username || url.password) {
      throw new TypeError("endpoint must not carry a user name or password; pass the login gate's credential in headers");
    }
    if (url.search || url.hash) {
      throw new TypeError("endpoint must not have a query or fragment");
    }
    this.#urlOrigin = url.origin;
    this.#basePath = url.pathname.replace(/\/+$/, "");
    this.endpoint = url.origin + this.#basePath;
    const origin = options.origin ?? url.origin;
    let parsed: URL;
    try {
      parsed = new URL(origin);
    } catch {
      throw new TypeError("origin is not a URL origin");
    }
    if (parsed.origin !== origin) {
      throw new TypeError("origin must be scheme://host[:port] with no path");
    }
    this.origin = origin;
    this.#headers = options.headers;
    // Neither fetch nor the global agents are direct under NODE_USE_ENV_PROXY.
    const transport = url.protocol === "https:" ? https : http;
    this.#agent = options.agent ?? new transport.Agent({ keepAlive: false });
    this.#timeoutMs = positive(options.timeoutMs, DEFAULT_TIMEOUT_MS, "timeoutMs");
    this.#maxResponseBytes = positive(options.maxResponseBytes, DEFAULT_MAX_RESPONSE_BYTES, "maxResponseBytes");
  }

  toJSON(): { endpoint: string; origin: string } {
    return { endpoint: this.endpoint, origin: this.origin };
  }

  [INSPECT](): string {
    return `${this.constructor.name} { endpoint: ${JSON.stringify(this.endpoint)} }`;
  }

  // Each call gets its own handler so concurrent requests never share credentials,
  // deadlines, response metadata or failures. Never retry a form with a single-use CSRF.
  protected page<I extends SI, O extends SO>(
    Operation: new (input: I) => Command<I, O, C, SI, SO>, ...errors: ErrorClass[]
  ) {
    return async (...args: PageArgs<I>): Promise<PageOutput<O>> => {
      const [input, options] = args;
      const values: Record<string, unknown> = { ...input };
      if (values.form != null) values.form = encodeForm(values.form);
      const command = new Operation(values as I);
      const schema = command.schema as StaticOperationSchema;
      const name = schema[2];
      const [method, path, code] = (schema[3] as { http: [string, string, number] }).http;
      for (const [, label] of path.matchAll(/\{(\w+)\}/g)) {
        const value = values[label!];
        if (typeof value !== "string" || !value || value === "." || value === "..") {
          throw new TypeError(`${name}: invalid path label`);
        }
      }
      if (method === "POST" && values.form == null) throw new TypeError(`${name}: form is required`);
      const timeout = AbortSignal.timeout(positive(options?.timeoutMs, this.#timeoutMs, "timeoutMs"));
      const signal = options?.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
      let contentType = "";
      let empty = false;
      let problem: ServiceError | undefined;
      try {
        const client = new this.sdk({
          endpoint: this.endpoint,
          maxAttempts: 1,
          requestHandler: { handle: async (request) => {
            const { res, bytes } = await this.#exchange(name, request, signal);
            contentType = res.headers["content-type"] ?? "";
            empty = bytes.length === 0;
            const status = res.statusCode!;
            const location = res.headersDistinct.location;
            if (status !== code || (status === 303 && !validLocation(this.routes, this.#basePath, location))) {
              problem = toError(name, errors, status, res.headers, contentType, bytes);
              throw new Error("page refused");
            }
            // restJson1 treats redirects as errors. Only normalize after checking
            // the exact modeled status and target. Never forward other headers.
            const response = new HttpResponse({
              statusCode: 200, body: bytes,
              headers: status === 303 ? { location: location![0]! } : {},
            });
            return { response };
          } },
        });
        const output = await client.send(command);
        // restJson1 returns null for a zero-length blob, common on a 303.
        const body = empty ? new Uint8Array() : "body" in output && output.body;
        if (!(body instanceof Uint8Array)) throw new Error("missing body");
        const result = { body: new Payload(body, contentType) };
        if ("location" in output) {
          const value = output.location;
          Object.defineProperty(result, "location", { get: () => value });
        }
        return Object.freeze(result) as PageOutput<O>;
      } catch (err) {
        if (problem) throw problem;
        const code = timeout.aborted ? "ETIMEDOUT" : signal.aborted ? "ABORT_ERR" : failure(err);
        throw new TransportError(name, code);
      }
    };
  }

  async #exchange(name: string, request: HttpRequest, signal: AbortSignal) {
    const query = buildQueryString(request.query ?? {});
    // Only the configured origin receives the gate credential, never a resolved host override.
    const url = this.#urlOrigin + request.path + (query ? `?${query}` : "");
    const headers = new Headers(await this.#userHeaders());
    if (request.method === "POST") {
      headers.set("content-type", "application/x-www-form-urlencoded");
      headers.set("origin", this.origin);
      headers.set("sec-fetch-site", "same-origin");
    }
    if (!headers.has("user-agent")) {
      headers.set("user-agent", `boopie-client-ts/${VERSION}`);
    }

    const res = await new Promise<http.IncomingMessage>((resolve, reject) => {
      const transport = url.startsWith("https:") ? https : http;
      const req = transport.request(url, {
        method: request.method, agent: this.#agent, headers: Object.fromEntries(headers), signal,
      }, resolve);
      req.on("error", reject);
      req.end(request.body);
    });
    const bytes = await readBody(res, this.#maxResponseBytes);
    signal.throwIfAborted();
    if (!bytes) throw new TransportError(name, "RESPONSE_TOO_LARGE");
    if (!res.statusCode || !res.complete) throw new TransportError(name, "INVALID_RESPONSE");
    return { res, bytes };
  }

  async #userHeaders(): Promise<HeadersInit> {
    const source = this.#headers;
    if (source === undefined) {
      return {};
    }
    const value = typeof source === "function" ? await source() : source;
    return value instanceof Headers ? value : { ...value };
  }
}

// ---- reading pages ----

/** A form on a page, with the values of its hidden inputs (such as `csrf`). */
export interface PageForm {
  readonly action: string;
  readonly method: string;
  readonly fields: Readonly<Record<string, string>>;
}

/** Every form on a page, in order. */
export function forms(page: Payload | string): PageForm[] {
  let html = typeof page === "string" ? page : page.text();
  html = html.replace(/<!--[\s\S]*?-->/g, "").replace(/<(script|style)\b[\s\S]*?<\/\1\s*>/gi, "");
  const found: PageForm[] = [];
  let current: { action: string; method: string; fields: Record<string, string> } | null = null;
  const tag = /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g;
  for (const m of html.matchAll(tag)) {
    const closing = m[1] === "/";
    const name = (m[2] ?? "").toLowerCase();
    if (name === "form") {
      if (current) {
        found.push(current);
        current = null;
      }
      if (!closing) {
        const attrs = attributes(m[3] ?? "");
        current = { action: attrs["action"] ?? "", method: (attrs["method"] ?? "get").toLowerCase(), fields: {} };
      }
    } else if (name === "input" && !closing && current) {
      const attrs = attributes(m[3] ?? "");
      const field = attrs["name"];
      if ((attrs["type"] ?? "").toLowerCase() === "hidden" && field !== undefined && !(field in current.fields)) {
        current.fields[field] = attrs["value"] ?? "";
      }
    }
  }
  if (current) {
    found.push(current);
  }
  return found.map((f) => Object.freeze({ ...f, fields: Object.freeze(f.fields) }));
}

/**
 * The hidden fields of the first form posting to `action` whose hidden fields
 * include every pair in `match`. Merge your own fields over them:
 * `{ ...formFields(page, "/r/abc/approve"), mode: "once" }`.
 */
export function formFields(
  page: Payload | string,
  action: string,
  match: Readonly<Record<string, string>> = {},
): Record<string, string> {
  for (const form of forms(page)) {
    if (form.action !== action) {
      continue;
    }
    if (Object.entries(match).every(([key, value]) => form.fields[key] === value)) {
      return { ...form.fields };
    }
  }
  throw new Error(`no form posts to ${action}`);
}

// ---- helpers ----

function positive(value: number | undefined, fallback: number, name: string): number {
  if (value === undefined) {
    return fallback;
  }
  if (!Number.isFinite(value) || value <= 0) {
    throw new TypeError(`${name} must be a positive number`);
  }
  return value;
}

function encodeForm(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (typeof value === "string" || value instanceof URLSearchParams) return Buffer.from(value.toString());
  if (!value || typeof value !== "object") throw new TypeError("invalid form");
  const params = new URLSearchParams();
  for (const pair of Array.isArray(value) ? value : Object.entries(value)) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string") throw new TypeError("invalid form pair");
    for (const field of Array.isArray(pair[1]) ? pair[1] : [pair[1]]) {
      if (typeof field !== "string") throw new TypeError("invalid form value");
      params.append(pair[0], field);
    }
  }
  return Buffer.from(params.toString());
}

/** Return undefined on overflow; early exit also destroys the response stream. */
async function readBody(res: http.IncomingMessage, max: number): Promise<Uint8Array | undefined> {
  if (Number(res.headers["content-length"]) > max) {
    res.destroy();
    return undefined;
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of res) {
    total += chunk.length;
    if (total > max) return undefined;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

function safeHeader(value: string): boolean {
  return value.length <= 2048 && !/[^\x20-\x7e]/.test(value);
}

function validLocation(routes: string[][], base: string, values?: string[]): boolean {
  const path = values?.[0];
  if (!path || values?.length !== 1 || !safeHeader(path) || !path.startsWith("/") || path.includes("//")) return false;
  // Accept only literal paths, not URL references, escapes or dot segments.
  if (/[^a-zA-Z0-9._~/-]/.test(path) || path.split("/").some((s) => s === "." || s === "..")) return false;
  const matches = (candidate: string) => {
    const parts = candidate.slice(1).split("/");
    return routes.some((route) => route.length === parts.length &&
      route.every((s, i) => s.startsWith("{") ? !!parts[i] : s === parts[i]));
  };
  return matches(path) || (base !== "" && path.startsWith(`${base}/`) && matches(path.slice(base.length)));
}

function toError(operation: string, errors: ErrorClass[], status: number, headers: http.IncomingHttpHeaders, contentType: string, bytes: Uint8Array): ServiceError {
  let type: ErrorClass | undefined;
  const named = headers["x-amzn-errortype"];
  if (typeof named === "string") {
    const name = named.split(":")[0]?.split("#").pop();
    type = errors.find((e) => e.errorName === name);
  }
  if (!type) {
    const byStatus = errors.filter((e) => e.httpStatus === status);
    if (byStatus.length === 1) {
      type = byStatus[0];
    }
  }
  const init = { operation, status, serverMessage: serverMessage(contentType, bytes) };
  if (status >= 300 && status < 400) return new ServiceError(init);
  return type ? new type(init) : new ServiceError(init);
}

/** The server's short message: `message` of a JSON body, or the first paragraph of a page. */
function serverMessage(contentType: string, bytes: Uint8Array): string {
  const text = decode(bytes.subarray(0, 64 * 1024), charset(contentType));
  const lowered = contentType.toLowerCase();
  let message = "";
  if (lowered.includes("json") || text.trimStart().startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (parsed && typeof parsed === "object") {
        const record = parsed as Record<string, unknown>;
        const value = record["message"] ?? record["Message"];
        message = typeof value === "string" ? value : "";
      }
    } catch {
      message = "";
    }
  } else if (lowered.includes("html") || text.trimStart().startsWith("<")) {
    const body = text.slice(Math.max(0, text.search(/<body[\s>]/i)));
    const para = /<p(?:\s[^>]*)?>([\s\S]*?)<\/p>/i.exec(body) ?? /<title>([\s\S]*?)<\/title>/i.exec(text);
    message = para ? entities((para[1] ?? "").replace(/<[^>]*>/g, "")) : "";
  } else {
    message = text.split("\n").find((line) => line.trim() !== "") ?? "";
  }
  message = message.replace(/[\u0000-\u001f\u007f\s]+/g, " ").trim();
  return message.length > MAX_MESSAGE ? `${message.slice(0, MAX_MESSAGE - 1)}…` : message;
}

function charset(contentType: string): string {
  return /charset\s*=\s*"?([^";\s]+)/i.exec(contentType)?.[1] ?? "utf-8";
}

function decode(bytes: Uint8Array, charset: string): string {
  let decoder: TextDecoder;
  try {
    decoder = new TextDecoder(charset);
  } catch {
    decoder = new TextDecoder("utf-8");
  }
  return decoder.decode(bytes);
}

function attributes(source: string): Record<string, string> {
  const out: Record<string, string> = {};
  const attr = /([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  for (const m of source.matchAll(attr)) {
    const key = (m[1] ?? "").toLowerCase();
    if (!(key in out)) {
      out[key] = entities(m[2] ?? m[3] ?? m[4] ?? "");
    }
  }
  return out;
}

const NAMED: Readonly<Record<string, string>> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };

function entities(text: string): string {
  return text.replace(/&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z]+);/g, (whole, ref: string) => {
    if (ref.startsWith("#")) {
      const code = ref[1] === "x" || ref[1] === "X" ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    return NAMED[ref] ?? whole;
  });
}
