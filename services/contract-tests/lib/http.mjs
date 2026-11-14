// A raw HTTP client plus the transcript every call is recorded into. node:http is used instead of
// fetch so the request target is sent exactly as written (percent-encoding, doubled slashes).
import { request } from "node:http";
import assert from "node:assert/strict";

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g;
const ISO_MS = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z/g;

export function rawRequest(base, method, path, { headers = {}, body } = {}) {
  const url = new URL(base);
  return new Promise((resolve, reject) => {
    const req = request(
      { host: url.hostname, port: url.port, method, path, headers: { connection: "close", ...headers } },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            contentType: res.headers["content-type"] ?? null,
            // Every response header except the clock, so a header one implementation adds or drops shows up.
            headers: Object.entries(res.headers).filter(([name]) => name !== "date").map(([name, value]) => name + ": " + value).sort(),
            text: Buffer.concat(chunks).toString("utf8"),
          })
        );
      }
    );
    req.setTimeout(30_000, () => req.destroy(new Error(`timeout: ${method} ${path}`)));
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

/** Replaces run-specific values so two implementations' transcripts can be compared byte for byte. */
export function makeNormalizer() {
  const seen = new Map();
  return (text) =>
    text
      .replace(UUID, (id) => {
        if (!seen.has(id)) seen.set(id, `<uuid:${seen.size + 1}>`);
        return seen.get(id);
      })
      .replace(ISO_MS, "<ts>");
}

/**
 * Turns an expected body with `<uuid>` and `<ts>` holes into a regex, asserts the whole text
 * matches it, and returns the captured values in order. Everything outside the holes is literal,
 * so key order, spacing and number formatting are all pinned.
 */
export function matchShape(text, shape) {
  const names = [];
  const pattern = shape
    .split(/(<uuid>|<ts>)/)
    .map((part) => {
      if (part === "<uuid>") { names.push("uuid"); return `(${UUID.source})`; }
      if (part === "<ts>") { names.push("ts"); return `(${ISO_MS.source})`; }
      return part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    })
    .join("");
  const match = new RegExp(`^${pattern}$`).exec(text);
  assert.ok(match, `body does not match the expected shape\n  expected: ${shape}\n  actual:   ${text}`);
  const out = { uuid: [], ts: [] };
  names.forEach((name, index) => out[name].push(match[index + 1]));
  return out;
}

export const JSON_TYPE = "application/json";
export const TEXT_TYPE = "text/plain; charset=UTF-8";

export function expectResponse(res, status, contentType, text) {
  const where = res.label ? `[${res.label}] ` : "";
  assert.equal(res.status, status, `${where}status (body: ${res.text.slice(0, 300)})`);
  assert.equal(res.contentType, contentType, `${where}content-type`);
  if (text !== undefined) assert.equal(res.text, text, `${where}body`);
}
