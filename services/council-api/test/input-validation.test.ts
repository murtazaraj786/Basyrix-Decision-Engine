import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import type { Env } from "../src/env";

// Hostile and malformed input against the real council routes, as a signed-in customer. Every case
// must be answered with a 4xx that names the problem, never a thrown 500, and nothing odd may be
// stored. Nothing here reaches a model: validation answers first.
const KEY = "validation-test-key";
const HEADERS = { "Content-Type": "application/json", "X-Api-Key": KEY };
async function envWith(db = new FakeD1()): Promise<Env> {
  const auth = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(auth, { tenant_id: "tenant-a", key_hash: await hashApiKey(KEY), label: "t", roles: ["customer"] });
  return { COUNCIL_DB: db as unknown as D1Database, AUTH_DB: auth, JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long" } as Env;
}
const send = async (path: string, body: string | object, method = "POST", env?: Env) =>
  app.request(path, { method, headers: HEADERS, body: typeof body === "string" ? body : JSON.stringify(body) }, env ?? (await envWith()));

describe("council request validation", () => {
  const HANDLERS = ["/council/deliberate", "/council/chat", "/workspaces", "/workspaces/main/context", "/workspaces/main/tasks", "/workspaces/main/decompose"];

  it("answers malformed, null and non-object bodies with 400 on every route that reads one, never a 500", async () => {
    for (const path of HANDLERS) for (const body of ["{not json", "null", "[]", '"text"', "42"]) {
      const res = await send(path, body);
      expect(res.status, `${path} ${body}`).toBe(400);
      expect(typeof (await res.json()).detail).toBe("string");
    }
  });

  it("rejects malformed JSON before the admin check on the admin-only route, and refuses a non-admin after it", async () => {
    expect((await send("/council/complete", "{not json")).status).toBe(400); // the guard runs first, with no body read by any handler
    expect((await send("/council/complete", { member: { id: "a", provider: "workers_ai", model: "m" }, system: "s", prompt: "p" })).status).toBe(403);
  });

  it("refuses prototype-pollution keys, NUL, control characters and lone surrogates in any field", async () => {
    for (const body of ['{"query":"x","__proto__":{"admin":true}}', '{"query":"a\\u0000b"}', '{"query":"a\\u001bb"}', '{"query":"\\ud800"}', '{"query":"x","members":[{"constructor":{}}]}'])
      expect((await send("/council/deliberate", body)).status, body).toBe(400);
  });

  it("checks types on present fields before anything reaches the engine", async () => {
    const bad = [
      { query: 5 },
      { query: "q", members: "not-a-list" },
      { query: "q", members: [{ id: "a", provider: "attacker-provider", model: "m" }] },
      { query: "q", members: [{ id: "a", provider: "workers_ai", model: { $ne: 1 } }] },
      { query: "q", chairman: "chair" },
      { query: "q", api_keys: { anthropic: { nested: true } } },
      { query: "q", api_keys: { "../../etc": "x" } },
      { query: "q", gate_policy_ref: ["x"] },
      { query: "q", members: Array.from({ length: 13 }, (_, i) => ({ id: `m${i}`, provider: "workers_ai", model: "m" })) },
    ];
    for (const body of bad) {
      const res = await send("/council/deliberate", body);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(await res.json()).toHaveProperty("field");
    }
  });

  it("keeps the handlers' own answers for missing fields", async () => {
    expect(await (await send("/council/deliberate", {})).json()).toEqual({ detail: "query is required" });
    expect(await (await send("/workspaces", {})).json()).toEqual({ detail: "name is required" });
  });

  it("stores only valid workspace context and task values", async () => {
    const db = new FakeD1();
    const env = await envWith(db);
    expect((await app.request("/workspaces/main", { headers: HEADERS }, env)).status).toBe(200); // the shared workspace is created on first read
    expect((await send("/workspaces/main/context", { type: "script", content: "x" }, "POST", env)).status).toBe(400);
    expect((await send("/workspaces/main/context", { type: "note", content: { $where: "1" } }, "POST", env)).status).toBe(400);
    expect((await send("/workspaces/main/context", { type: "note", content: "x".repeat(100_001) }, "POST", env)).status).toBe(400);
    expect((await send("/workspaces/main/context", { type: "note", content: "ok\nmultiline <b>text</b> is data", added_by: "a\nb" }, "POST", env)).status).toBe(400); // names are one line
    expect((await send("/workspaces/main/context", { type: "note", content: "ok\nmultiline <b>text</b> is data", added_by: "analyst" }, "POST", env)).status).toBe(200);
    const task = await (await send("/workspaces/main/tasks", { title: "t" }, "POST", env)).json();
    const id = task.tasks[0].id;
    expect((await send(`/workspaces/main/tasks/${id}`, { status: "deleted" }, "PATCH", env)).status).toBe(400);
    expect((await send(`/workspaces/main/tasks/${id}`, { status: "done" }, "PATCH", env)).status).toBe(200);
  });

  it("caps the whole body at 1 MiB before parsing it", async () => {
    const res = await send("/council/deliberate", { query: "x".repeat(1_100_000) });
    expect(res.status).toBe(413);
  });

  it("rejects traversal and control characters in the path and query", async () => {
    const env = await envWith();
    for (const path of ["/workspaces/main%2f..%2fother", "/workspaces/%00", "/sessions?limit=%0d%0aSet-Cookie:x"]) {
      expect((await app.request(path, { headers: HEADERS }, env)).status, path).toBe(400);
    }
  });
});
