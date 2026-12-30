/**
 * Input validation for the backend Workers: a global guard and a small schema checker. No dependency,
 * and no change to what a handler already decides: schemas check the type, size and content of fields
 * that are PRESENT, and leave "is it there" to the handler, so existing messages and status codes for
 * missing fields stay as they are.
 *
 * What this stops, and what it does not:
 *   - Stops: oversized bodies, malformed JSON, prototype-pollution keys, NUL and control characters,
 *     bidi-override spoofing, lone surrogates (which break D1 binds), wrong types reaching an engine,
 *     unbounded arrays and objects, and path or query strings with NUL, control characters or encoded-slash traversal (plain and %2e dot segments are already resolved by the URL parser before any code sees them).
 *   - Does not replace parameterised SQL (already used everywhere) or output encoding at the page.
 *     A schema cannot tell a legitimate `<script>` in a note from an attack, so free text is stored as
 *     text and escaped where it is rendered. Every string is bounded and cleaned; none is "sanitised"
 *     by deleting characters, which would silently change what the user wrote.
 */
export type Spec =
  | { t: "string"; max: number; min?: number; pattern?: RegExp; multiline?: boolean; lenient?: boolean; required?: boolean }
  | { t: "number"; min?: number; max?: number; int?: boolean; required?: boolean }
  | { t: "boolean"; required?: boolean }
  | { t: "enum"; values: readonly string[]; required?: boolean }
  | { t: "array"; of: Spec; max: number; required?: boolean }
  | { t: "object"; shape: Record<string, Spec>; strict?: boolean; required?: boolean }
  | { t: "record"; of: Spec; maxKeys: number; keyPattern?: RegExp; required?: boolean }
  /** An opaque JSON value the service stores or forwards. Bounded by depth, size and content only. */
  | { t: "json"; maxBytes: number; required?: boolean };

export const str = (max: number, o: Omit<Extract<Spec, { t: "string" }>, "t" | "max"> = {}): Spec => ({ t: "string", max, ...o });
export const text = (max: number): Spec => ({ t: "string", max, multiline: true });
/** Raw log or event text from a feed: bounded and well-formed, but control bytes are data, not an attack. */
export const logText = (max: number): Spec => ({ t: "string", max, multiline: true, lenient: true });
export const required = <T extends Spec>(spec: T): T => ({ ...spec, required: true });
export const num = (o: Omit<Extract<Spec, { t: "number" }>, "t"> = {}): Spec => ({ t: "number", ...o });
export const bool: Spec = { t: "boolean" };
export const oneOf = (...values: string[]): Spec => ({ t: "enum", values });
export const list = (of: Spec, max: number): Spec => ({ t: "array", of, max });
export type ObjectSpec = Extract<Spec, { t: "object" }>;
export const obj = (shape: Record<string, Spec>, o: { strict?: boolean } = {}): ObjectSpec => ({ t: "object", shape, ...o });
export const rec = (of: Spec, maxKeys: number, keyPattern?: RegExp): Spec => ({ t: "record", of, maxKeys, keyPattern });
export const json = (maxBytes: number): Spec => ({ t: "json", maxBytes });
/** Identifiers: ids, slugs, model names, enum-like strings. One line, no spaces. */
export const ID = /^[A-Za-z0-9][A-Za-z0-9_.:@/+-]*$/;

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
// NUL is never acceptable. Other C0 controls (except tab, LF, CR), DEL and C1 controls are refused in
// ordinary fields. Of the bidi characters only the two overrides are refused: they exist to spoof file
// names and addresses, whereas embeddings and isolates are needed by real Arabic and Hebrew text.
const NUL = /\u0000/;
const CONTROL = /[\u0001-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u202D\u202E]/;
const LINE_BREAK = /[\r\n\u2028\u2029]/;

export const MAX_DEPTH = 16;
export const MAX_NODES = 20_000;

/** Why a string is not acceptable, or null. Never echoes the value. `lenient` is for raw log ingest, where control bytes are data. */
export function badString(value: string, multiline: boolean, lenient = false): string | null {
  if (NUL.test(value)) return "contains a NUL character";
  if (!lenient && CONTROL.test(value)) return "contains control characters";
  if (!multiline && LINE_BREAK.test(value)) return "must be a single line";
  if ((value as string & { isWellFormed?: () => boolean }).isWellFormed?.() === false) return "is not valid Unicode";
  return null;
}

/** Structural checks on any parsed JSON: depth, size, forbidden keys, bad strings. Returns the problem or null. */
export function inspectJson(value: unknown, lenient = false): string | null {
  let nodes = 0;
  const walk = (v: unknown, depth: number): string | null => {
    if (++nodes > MAX_NODES) return "body has too many values";
    if (depth > MAX_DEPTH) return "body is nested too deeply";
    if (typeof v === "string") { const bad = badString(v, true, lenient); return bad ? `a value ${bad}` : null; }
    if (Array.isArray(v)) { for (const item of v) { const bad = walk(item, depth + 1); if (bad) return bad; } return null; }
    if (v !== null && typeof v === "object") {
      for (const [k, item] of Object.entries(v)) {
        if (FORBIDDEN_KEYS.has(k)) return "body contains a forbidden key";
        const badKey = badString(k, false, lenient);
        if (badKey) return `a key ${badKey}`;
        const bad = walk(item, depth + 1);
        if (bad) return bad;
      }
    }
    return null;
  };
  return walk(value, 0);
}

function describe(spec: Spec): string {
  switch (spec.t) {
    case "string": return `a string of ${spec.min ? `${spec.min} to ` : "at most "}${spec.max} characters`;
    case "number": return `a ${spec.int ? "whole " : ""}number${spec.min !== undefined || spec.max !== undefined ? ` between ${spec.min ?? "-inf"} and ${spec.max ?? "inf"}` : ""}`;
    case "boolean": return "true or false";
    case "enum": return `one of ${spec.values.join(", ")}`;
    case "array": return `a list of at most ${spec.max} items`;
    case "object": case "record": return "an object";
    case "json": return "a JSON value";
  }
}

/** The first problem with `value` against `spec`, as "path must be ...", or null. `undefined` and `null` mean absent. */
export function problem(spec: Spec, value: unknown, path: string): string | null {
  if (value === undefined || value === null) return spec.required ? `${path} is required` : null;
  const bad = () => `${path} must be ${describe(spec)}`;
  switch (spec.t) {
    case "string": {
      if (typeof value !== "string" || value.length > spec.max || (spec.min !== undefined && value.length < spec.min)) return bad();
      const why = badString(value, spec.multiline === true, spec.lenient === true);
      if (why) return `${path} ${why}`;
      if (spec.pattern && !spec.pattern.test(value)) return `${path} has an unsupported format`;
      return null;
    }
    case "number":
      if (typeof value !== "number" || !Number.isFinite(value) || (spec.int && !Number.isInteger(value))) return bad();
      if ((spec.min !== undefined && value < spec.min) || (spec.max !== undefined && value > spec.max)) return bad();
      return null;
    case "boolean": return typeof value === "boolean" ? null : bad();
    case "enum": return typeof value === "string" && spec.values.includes(value) ? null : bad();
    case "array": {
      if (!Array.isArray(value) || value.length > spec.max) return bad();
      for (let i = 0; i < value.length; i++) { const p = problem({ ...spec.of, required: false }, value[i], `${path}[${i}]`); if (p) return p; }
      return null;
    }
    case "object": {
      if (typeof value !== "object" || Array.isArray(value)) return bad();
      const record = value as Record<string, unknown>;
      if (spec.strict) for (const k of Object.keys(record)) if (!(k in spec.shape)) return `${path}.${k} is not a supported field`;
      for (const [k, field] of Object.entries(spec.shape)) { const p = problem(field, record[k], path ? `${path}.${k}` : k); if (p) return p; }
      return null;
    }
    case "record": {
      if (typeof value !== "object" || Array.isArray(value)) return bad();
      const entries = Object.entries(value as Record<string, unknown>);
      if (entries.length > spec.maxKeys) return bad();
      for (const [k, item] of entries) {
        if (spec.keyPattern && !spec.keyPattern.test(k)) return `${path} has a key with an unsupported format`;
        const p = problem({ ...spec.of, required: false }, item, `${path}.${k}`);
        if (p) return p;
      }
      return null;
    }
    case "json": {
      const bad = inspectJson(value);
      if (bad) return `${path}: ${bad}`;
      return JSON.stringify(value).length <= spec.maxBytes ? null : `${path} is too large`;
    }
  }
}

export interface ValidateContext {
  req: { header(name: string): string | undefined; method: string; path: string; url: string; text(): Promise<string>; raw: Request };
}
const bad = (status: number, detail: string, field?: string): Response =>
  new Response(JSON.stringify(field ? { detail, field } : { detail }), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

export const DEFAULT_MAX_BYTES = 1024 * 1024;
/** The body as text, or null once it exceeds `cap` bytes. Reads a clone and cancels as soon as the cap is passed. */
async function readBounded(request: Request, cap: number): Promise<string | null> {
  const stream = request.clone().body;
  if (!stream) return "";
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    // Not awaited: cancelling one branch of a cloned stream resolves only once the other branch is done too.
    if (size > cap) { void reader.cancel().catch(() => undefined); return null; }
    chunks.push(value);
  }
  const joined = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) { joined.set(chunk, at); at += chunk.byteLength; }
  return new TextDecoder().decode(joined);
}

const BODY_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * Global guard, installed after rateLimit() and before routes. It reads a JSON body once (Hono caches
 * the text, so handlers' own c.req.json() calls are free) and rejects the request before any handler
 * runs if the path, query or body is unacceptable. Non-JSON bodies (uploads) are left to their routes.
 */
/**
 * `deferToHandler` is for Workers with a Rust twin held to byte-identical responses (services/contract-tests):
 * an unparseable or over-cap body is passed on so the handler answers it exactly as the twin does, and
 * only hostile structure the twin has no opinion on is rejected here. Port the guard to Rust to retire it.
 */
export function inputGuard(options: { maxBytes?: number; limits?: ReadonlyArray<readonly [RegExp, number]>; lenientPaths?: readonly RegExp[]; deferToHandler?: boolean } = {}) {
  return async (c: ValidateContext, next: () => Promise<void>): Promise<Response | void> => {
    const url = new URL(c.req.url);
    let target: string;
    try { target = `${decodeURIComponent(url.pathname)}?${decodeURIComponent(url.search.slice(1))}`; }
    catch { return bad(400, "the request path or query is not valid"); }
    if (NUL.test(target) || CONTROL.test(target) || LINE_BREAK.test(target) || /(^|[\/\\])\.\.([\/\\]|$|\?)/.test(target)) return bad(400, "the request path or query is not valid");
    if (url.search.length > 8192) return bad(414, "the query string is too long");
    if (!BODY_METHODS.has(c.req.method)) return next();
    const type = (c.req.header("content-type") ?? "").toLowerCase();
    if (!type.includes("json")) return next();
    const cap = options.limits?.find(([pattern]) => pattern.test(c.req.path))?.[1] ?? options.maxBytes ?? DEFAULT_MAX_BYTES;
    const declared = Number(c.req.header("content-length") ?? 0);
    if (Number.isFinite(declared) && declared > cap) return options.deferToHandler ? next() : bad(413, "the request body is too large");
    // Read a clone, never the request itself: a handler that streams its own bounded read still can.
    // The read stops at the cap, so a chunked body with no Content-Length cannot be buffered whole.
    const body = await readBounded(c.req.raw, cap);
    if (body === null) return options.deferToHandler ? next() : bad(413, "the request body is too large");
    if (body.trim() === "") return next();
    let parsed: unknown;
    try { parsed = JSON.parse(body); } catch { return options.deferToHandler ? next() : bad(400, "the request body is not valid JSON"); }
    const why = inspectJson(parsed, options.lenientPaths?.some((pattern) => pattern.test(c.req.path)) ?? false);
    if (why) return bad(400, `the request body was rejected: ${why}`);
    return next();
  };
}

/**
 * Parse and check a JSON body against `spec`. Returns the original object (unknown fields kept unless
 * the spec is strict), or a ready 400. An empty body is `{}`, so a handler's own "x is required" still
 * answers; a root that is not an object is refused.
 */
export async function readJson<T = Record<string, any>>(c: ValidateContext, spec: ObjectSpec, options: { lenient?: boolean } = {}): Promise<{ ok: true; value: T } | { ok: false; response: Response }> {
  const raw = await c.req.text();
  let value: unknown = {};
  if (raw.trim() !== "") {
    try { value = JSON.parse(raw); } catch { return { ok: false, response: bad(400, "the request body is not valid JSON") }; }
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return { ok: false, response: bad(400, "the request body must be a JSON object") };
  const why = inspectJson(value, options.lenient === true);
  if (why) return { ok: false, response: bad(400, `the request body was rejected: ${why}`) };
  const p = problem(spec, value, "");
  if (p) { const field = p.split(/[ [.]/).filter(Boolean)[0]; return { ok: false, response: bad(400, p.replace(/^\./, ""), field) }; }
  return { ok: true, value: value as T };
}
