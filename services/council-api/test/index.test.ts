import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import type { Env } from "../src/env";

const CUSTOMER_KEY = "tenant-a-key";
const AUTH = { "X-Api-Key": CUSTOMER_KEY };
const JSON_AUTH = { "Content-Type": "application/json", "X-Api-Key": CUSTOMER_KEY };

/** A read-only role on the same tenant -- `demo` holds council:"read" but not "write". */
const READER_KEY = "tenant-a-reader-key";
const READER_AUTH = { "X-Api-Key": READER_KEY };

async function seedAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(CUSTOMER_KEY), label: "customer", roles: ["customer"] });
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(READER_KEY), label: "reader", roles: ["demo"] });
  return db;
}

const TEST_ENV = async (db: FakeD1): Promise<Env> =>
  ({ COUNCIL_DB: db as unknown as D1Database, AUTH_DB: await seedAuthDb(), JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long" }) as Env;

const MEMBERS = [
  { id: "alpha", provider: "workers_ai", model: "@cf/test/alpha" },
  { id: "beta", provider: "workers_ai", model: "@cf/test/beta" },
];
const CHAIRMAN = { id: "chair", provider: "workers_ai", model: "@cf/test/chair" };

/**
 * Live-mode AI bindings. Supplying any binding at all puts resolveMode into "live"; the other
 * tests deliberately leave it off so every provider resolves to mock. These two cover the shapes
 * a real Workers AI model answers with — the OpenAI envelope the newer models use, and a reply
 * carrying no text at all.
 */
const OPENAI_ENVELOPE_AI_ENV = async (db: FakeD1): Promise<Env> =>
  ({ ...(await TEST_ENV(db)), AI: { run: async () => ({ choices: [{ message: { content: "a live reply" } }] }) } }) as unknown as Env;

const FAILING_AI_ENV = async (db: FakeD1): Promise<Env> =>
  ({ ...(await TEST_ENV(db)), AI: { run: async () => ({ usage: { total_tokens: 0 } }) } }) as unknown as Env;

describe("GET /health", () => {
  it("reports ok", async () => {
    const res = await app.request("/health", { headers: AUTH }, await TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.service).toBe("council-api");
  });
});

describe("POST /council/deliberate", () => {
  it("runs a deliberation and returns the full record", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/council/deliberate",
      {
        method: "POST",
        headers: JSON_AUTH,
        body: JSON.stringify({ query: "Should we isolate host-42?", members: MEMBERS, chairman: CHAIRMAN, gate_policy_ref: "governance.council.auto_publish_v1" }),
      },
      await TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.session_id).toBeDefined();
    expect(body.responses).toHaveLength(2);
    expect(body.gate_decision).not.toBeNull();
  });

  it("rejects a request missing a query", async () => {
    const res = await app.request(
      "/council/deliberate",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ members: MEMBERS, chairman: CHAIRMAN }) },
      await TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("includes the verification stage in the returned record", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/council/deliberate",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ query: "test query", members: MEMBERS, chairman: CHAIRMAN }) },
      await TEST_ENV(db)
    );
    const body = await res.json();
    expect(body.verifications).toHaveLength(2);
    expect(typeof body.verification_score).toBe("number");
  });

  it("accepts per-request api_keys without persisting them into the session record", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/council/deliberate",
      {
        method: "POST",
        headers: JSON_AUTH,
        body: JSON.stringify({
          query: "test query",
          members: MEMBERS,
          chairman: CHAIRMAN,
          api_keys: { anthropic: "sk-test-should-not-be-stored" },
        }),
      },
      await TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(JSON.stringify(body)).not.toContain("sk-test-should-not-be-stored");
  });
});

describe("GET /council/sessions", () => {
  const run = async (db: FakeD1, query: string) =>
    app.request(
      "/council/deliberate",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ query, members: MEMBERS, chairman: CHAIRMAN, gate_policy_ref: "governance.council.auto_publish_v1" }) },
      await TEST_ENV(db)
    );

  it("lists past deliberations newest first, as summaries rather than full records", async () => {
    const db = new FakeD1();
    await run(db, "first question");
    await new Promise((resolve) => setTimeout(resolve, 5));
    await run(db, "second question");

    const res = await app.request("/council/sessions", { headers: AUTH }, await TEST_ENV(db));
    expect(res.status).toBe(200);
    const rows = await res.json();
    expect(rows.map((r: { query: string }) => r.query)).toEqual(["second question", "first question"]);
    expect(rows[0]).toMatchObject({ member_count: 2, halted: false, gate_result: "allow" });
    expect(rows[0].answer.length).toBeGreaterThan(0);
    expect(typeof rows[0].consensus_score).toBe("number");
    expect(rows[0]).not.toHaveProperty("responses"); // the trace is fetched per session, not in the list
  });

  it("only lists the caller's own tenant", async () => {
    const db = new FakeD1();
    await run(db, "tenant-a question");
    db.sessions.push({ session_id: "other", tenant_id: "tenant-b", ts: "2999-01-01T00:00:00.000Z", query: "tenant-b secret question", record: "{}" });

    const rows = await (await app.request("/council/sessions", { headers: AUTH }, await TEST_ENV(db))).json();
    expect(rows.map((r: { query: string }) => r.query)).toEqual(["tenant-a question"]);
  });

  it("is readable by a read-only role", async () => {
    const db = new FakeD1();
    await run(db, "q");
    const res = await app.request("/council/sessions", { headers: READER_AUTH }, await TEST_ENV(db));
    expect(res.status).toBe(200);
    expect(await res.json()).toHaveLength(1);
  });

  it("still lists a session whose stored record no longer parses", async () => {
    const db = new FakeD1();
    db.sessions.push({ session_id: "broken", tenant_id: "tenant-a", ts: "2026-01-01T00:00:00.000Z", query: "damaged", record: "{not json" });
    const rows = await (await app.request("/council/sessions", { headers: AUTH }, await TEST_ENV(db))).json();
    expect(rows).toEqual([expect.objectContaining({ session_id: "broken", query: "damaged", answer: "", consensus_score: null })]);
  });

  it("caps the page size", async () => {
    const db = new FakeD1();
    for (let i = 0; i < 3; i++) db.sessions.push({ session_id: `s${i}`, tenant_id: "tenant-a", ts: `2026-01-0${i + 1}T00:00:00.000Z`, query: `q${i}`, record: "{}" });
    const rows = await (await app.request("/council/sessions?limit=2", { headers: AUTH }, await TEST_ENV(db))).json();
    expect(rows.map((r: { session_id: string }) => r.session_id)).toEqual(["s2", "s1"]);
  });
});

describe("GET /council/sessions/:id", () => {
  it("retrieves a previously-run deliberation", async () => {
    const db = new FakeD1();
    const runRes = await app.request(
      "/council/deliberate",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ query: "test query", members: MEMBERS, chairman: CHAIRMAN }) },
      await TEST_ENV(db)
    );
    const { session_id } = await runRes.json();
    const getRes = await app.request(`/council/sessions/${session_id}`, { headers: AUTH }, await TEST_ENV(db));
    expect(getRes.status).toBe(200);
    const body = await getRes.json();
    expect(body.query).toBe("test query");
  });

  it("404s for an unknown session id", async () => {
    const res = await app.request("/council/sessions/does-not-exist", { headers: AUTH }, await TEST_ENV(new FakeD1()));
    expect(res.status).toBe(404);
  });
});

describe("GET/POST /council/chat", () => {
  it("creates the shared thread on first access", async () => {
    const db = new FakeD1();
    const res = await app.request("/council/chat", { headers: AUTH }, await TEST_ENV(db));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.thread_id).toBe("main:tenant-a");
    expect(body.messages).toEqual([]);
    expect(db.chatThreads).toHaveLength(1);
  });

  // The permission middleware derives need from the HTTP method, so a GET is only ever checked as
  // "read" -- a read-only role reaching a create-if-missing handler would otherwise write a row.
  it("does not create a row when a read-only role loads the thread", async () => {
    const db = new FakeD1();
    const res = await app.request("/council/chat", { headers: READER_AUTH }, await TEST_ENV(db));
    expect(res.status).toBe(200);
    expect((await res.json()).messages).toEqual([]);
    expect(db.chatThreads).toHaveLength(0);
  });

  // Chat calls a provider directly rather than through runCouncil's stages, so it is the other
  // surface the Workers AI envelope difference reaches: a member on nemotron-3 or gemma-4 replied
  // "⚠ workers_ai returned no text" to every message until extraction learned the OpenAI shape.
  it("gets a reply from a member whose model returns the OpenAI envelope", async () => {
    const res = await app.request(
      "/council/chat",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ message: "hello council", members: MEMBERS }) },
      await OPENAI_ENVELOPE_AI_ENV(new FakeD1())
    );
    expect(res.status).toBe(200);
    const replies = (await res.json()).messages.filter((m: any) => m.role === "member");
    expect(replies).toHaveLength(2);
    expect(replies.every((m: any) => m.content === "a live reply")).toBe(true);
  });

  // A provider that genuinely cannot be reached still degrades per-member rather than failing the
  // whole thread -- the other members' replies are worth keeping.
  it("marks only the unreachable member when a provider call fails", async () => {
    const res = await app.request(
      "/council/chat",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ message: "hello council", members: MEMBERS }) },
      await FAILING_AI_ENV(new FakeD1())
    );
    expect(res.status).toBe(200);
    const replies = (await res.json()).messages.filter((m: any) => m.role === "member");
    expect(replies).toHaveLength(2);
    expect(replies[0].content).toMatch(/⚠ .*@cf\/test\/alpha/);
  });

  it("posts a message and gets every member's reply, visible on the next GET", async () => {
    const db = new FakeD1();
    const postRes = await app.request(
      "/council/chat",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ message: "hello council", members: MEMBERS }) },
      await TEST_ENV(db)
    );
    expect(postRes.status).toBe(200);
    const posted = await postRes.json();
    expect(posted.messages).toHaveLength(3);

    const getRes = await app.request("/council/chat", { headers: AUTH }, await TEST_ENV(db));
    const fetched = await getRes.json();
    expect(fetched.messages).toHaveLength(3);
  });

  it("rejects a request missing a message", async () => {
    const res = await app.request(
      "/council/chat",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ members: MEMBERS }) },
      await TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("does not persist api_keys into the thread", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/council/chat",
      {
        method: "POST",
        headers: JSON_AUTH,
        body: JSON.stringify({ message: "hi", members: MEMBERS, api_keys: { anthropic: "sk-test-should-not-be-stored" } }),
      },
      await TEST_ENV(db)
    );
    const body = await res.json();
    expect(JSON.stringify(body)).not.toContain("sk-test-should-not-be-stored");
  });
});

describe("GET /council/models", () => {
  it("lists the hosted catalogue and the defaults for any council reader", async () => {
    const res = await app.request("/council/models", { headers: READER_AUTH }, await TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.workers_ai.length).toBeGreaterThan(15);
    expect(body.default_members.length).toBe(5);
    expect(body.chat_fallback).toBe("@cf/zai-org/glm-4.7-flash");
  });
});

describe("DELETE /council/chat/messages/:id", () => {
  it("deletes a turn for a writer and 404s an unknown id", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const posted = await (await app.request("/council/chat", { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ message: "delete me", members: MEMBERS }) }, env)).json();
    const userMsg = posted.messages.find((m: { role: string }) => m.role === "user");
    const res = await app.request(`/council/chat/messages/${userMsg.id}`, { method: "DELETE", headers: AUTH }, env);
    expect(res.status).toBe(200);
    expect((await res.json()).messages).toEqual([]);
    expect((await app.request("/council/chat/messages/missing", { method: "DELETE", headers: AUTH }, env)).status).toBe(404);
  });

  it("is refused for a read-only role", async () => {
    const res = await app.request("/council/chat/messages/x", { method: "DELETE", headers: READER_AUTH }, await TEST_ENV(new FakeD1()));
    expect(res.status).toBe(403);
  });
});

describe("DELETE /workspaces/main/{tasks,context}", () => {
  async function seeded() {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const post = (path: string, body: object) => app.request(path, { method: "POST", headers: JSON_AUTH, body: JSON.stringify(body) }, env);
    await app.request("/workspaces/main", { headers: AUTH }, env); // a writer's first GET creates it
    await post("/workspaces/main/tasks", { title: "one" });
    await post("/workspaces/main/tasks", { title: "two" });
    await post("/workspaces/main/context", { content: "a note", added_by: "me" });
    const ws = await (await post("/workspaces/main/context", { content: "another", added_by: "me" })).json();
    return { env, ws };
  }
  const del = (path: string, env: Env, headers = AUTH) => app.request(path, { method: "DELETE", headers }, env);

  it("deletes one task, then all of them, and 404s an id that is already gone", async () => {
    const { env, ws } = await seeded();
    const [first, second] = ws.tasks;
    const one = await (await del(`/workspaces/main/tasks/${first.id}`, env)).json();
    expect(one.tasks.map((t: { title: string }) => t.title)).toEqual([second.title]);
    expect(one.context).toHaveLength(2);
    expect((await del(`/workspaces/main/tasks/${first.id}`, env)).status).toBe(404);
    const all = await (await del("/workspaces/main/tasks", env)).json();
    expect(all.tasks).toEqual([]);
    expect(all.context).toHaveLength(2);
    expect((await del("/workspaces/main/tasks", env)).status).toBe(200);
  });

  it("deletes one context entry, then all of them, leaving tasks alone", async () => {
    const { env, ws } = await seeded();
    const one = await (await del(`/workspaces/main/context/${ws.context[0].id}`, env)).json();
    expect(one.context.map((e: { content: string }) => e.content)).toEqual(["another"]);
    const all = await (await del("/workspaces/main/context", env)).json();
    expect(all.context).toEqual([]);
    expect(all.tasks).toHaveLength(2);
  });

  it("PATCH accepts the 'main' alias too", async () => {
    const { env, ws } = await seeded();
    const res = await app.request(`/workspaces/main/tasks/${ws.tasks[0].id}`, { method: "PATCH", headers: JSON_AUTH, body: JSON.stringify({ status: "done" }) }, env);
    expect(res.status).toBe(200);
    expect((await res.json()).tasks[0].status).toBe("done");
  });

  it("is refused for a read-only role", async () => {
    const env = await TEST_ENV(new FakeD1());
    expect((await del("/workspaces/main/tasks", env, READER_AUTH)).status).toBe(403);
    expect((await del("/workspaces/main/context/x", env, READER_AUTH)).status).toBe(403);
  });
});

describe("GET /workspaces/main", () => {
  it("does not create a row when a read-only role loads it", async () => {
    const db = new FakeD1();
    const res = await app.request("/workspaces/main", { headers: READER_AUTH }, await TEST_ENV(db));
    expect(res.status).toBe(200);
    expect((await res.json()).workspace_id).toBe("main:tenant-a");
    expect(db.workspaces).toHaveLength(0);
  });

  it("creates the shared workspace on first access and returns the same one thereafter", async () => {
    const db = new FakeD1();
    const first = await app.request("/workspaces/main", { headers: AUTH }, await TEST_ENV(db));
    expect(first.status).toBe(200);
    const firstBody = await first.json();
    expect(firstBody.workspace_id).toBe("main:tenant-a");

    await app.request(
      "/workspaces/main/tasks",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ title: "shared task" }) },
      await TEST_ENV(db)
    );
    const second = await app.request("/workspaces/main", { headers: AUTH }, await TEST_ENV(db));
    const secondBody = await second.json();
    expect(secondBody.tasks).toHaveLength(1);
  });
});

describe("workspaces", () => {
  it("creates and retrieves a workspace", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/workspaces",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "Incident 42", participants: ["alice"] }) },
      await TEST_ENV(db)
    );
    expect(createRes.status).toBe(200);
    const ws = await createRes.json();
    const getRes = await app.request(`/workspaces/${ws.workspace_id}`, { headers: AUTH }, await TEST_ENV(db));
    expect(getRes.status).toBe(200);
  });

  it("adds context and a task, then updates the task", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/workspaces",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "test", participants: [] }) },
      await TEST_ENV(db)
    );
    const ws = await createRes.json();

    const ctxRes = await app.request(
      `/workspaces/${ws.workspace_id}/context`,
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ type: "note", content: "hello", added_by: "alice" }) },
      await TEST_ENV(db)
    );
    expect(ctxRes.status).toBe(200);

    const taskRes = await app.request(
      `/workspaces/${ws.workspace_id}/tasks`,
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ title: "Isolate host-42" }) },
      await TEST_ENV(db)
    );
    expect(taskRes.status).toBe(200);
    const withTask = await taskRes.json();
    const taskId = withTask.tasks[0].id;

    const patchRes = await app.request(
      `/workspaces/${ws.workspace_id}/tasks/${taskId}`,
      { method: "PATCH", headers: JSON_AUTH, body: JSON.stringify({ status: "done" }) },
      await TEST_ENV(db)
    );
    expect(patchRes.status).toBe(200);
    const patched = await patchRes.json();
    expect(patched.tasks[0].status).toBe("done");
  });

  it("404s adding a task to an unknown workspace", async () => {
    const res = await app.request(
      "/workspaces/does-not-exist/tasks",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ title: "x" }) },
      await TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(404);
  });

  it("decomposes a goal into tasks via the council", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/workspaces",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "test", participants: [] }) },
      await TEST_ENV(db)
    );
    const ws = await createRes.json();
    const res = await app.request(
      `/workspaces/${ws.workspace_id}/decompose`,
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ goal: "Respond to host-42", members: MEMBERS, chairman: CHAIRMAN }) },
      await TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.workspace.tasks.length).toBeGreaterThan(0);
    expect(body.session.session_id).toBeDefined();
  });
});
