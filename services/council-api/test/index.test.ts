import { describe, expect, it, vi } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, createSession, createUser, hashApiKey, signSession } from "../../shared/auth";
import { saveSetupCredential } from "../../shared/auth/setup-vault";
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

describe("retired Workers AI model preflight", () => {
  const retired = "@cf/deepseek-ai/deepseek-v4-pro-0813";
  const stale = { id: "stale", provider: "workers_ai", model: retired };
  it("rejects stale member or chairman before any live inference or chat state is created", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const run = vi.fn(async () => ({ response: "unexpected" }));
    env.AI = { run } as unknown as Ai;
    for (const [path, body] of [
      ["/council/deliberate", { query: "test", members: MEMBERS, chairman: stale }],
      ["/council/deliberate", { query: "test", members: [MEMBERS[0], stale], chairman: CHAIRMAN }],
      ["/council/chat", { message: "test", members: [MEMBERS[0], stale] }],
      ["/workspaces/main/decompose", { goal: "test", members: MEMBERS, chairman: stale }],
    ] as const) {
      const res = await app.request(path, { method: "POST", headers: JSON_AUTH, body: JSON.stringify(body) }, env);
      expect(res.status).toBe(422);
      const result = await res.json();
      expect(result.detail).toContain(retired);
      expect(result.detail).toContain("Connection setup");
    }
    expect(run).not.toHaveBeenCalled();
    expect(db.chatThreads).toHaveLength(0);
  });

  it("preserves an explicit unlisted but not confirmed retired model selection", async () => {
    const unlisted = { id: "old-fast", provider: "workers_ai", model: "@cf/meta/llama-3.1-8b-instruct-fast" };
    const res = await app.request("/council/deliberate", { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ query: "test", members: [MEMBERS[0], unlisted], chairman: CHAIRMAN }) }, await TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    expect((await res.json()).members.map((m: {model: string}) => m.model)).toContain(unlisted.model);
  });

  it("still deliberates with no explicitly selected models using the active defaults in mock mode", async () => {
    const res = await app.request("/council/deliberate", { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ query: "test" }) }, await TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    expect((await res.json()).responses).toHaveLength(5);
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
    expect(body.workers_ai.length).toBeGreaterThanOrEqual(10);
    expect(body.retired_workers_ai).toContain("@cf/deepseek-ai/deepseek-v4-pro-0813");
    expect(body.unlisted_workers_ai).toContain("@cf/meta/llama-3.1-8b-instruct-fast");
    expect(body.retired_workers_ai).not.toContain("@cf/meta/llama-3.1-8b-instruct-fast");
    expect(body.workers_ai.every((m: { id: string }) => !body.retired_workers_ai.includes(m.id))).toBe(true);
    expect(body.default_members.length).toBe(5);
    expect(body.chat_fallback).toBe("@cf/openai/gpt-oss-20b");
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

it("uses only the signed-in member's workspace key for Chat", async () => {
  const env = await TEST_ENV(new FakeD1());
  env.SETUP_VAULT_KEY = "ab".repeat(32);
  env.BASYRIX_REASONER_MODE = "live";
  const user = await createUser(env.AUTH_DB, {
    tenant_id: "tenant-a", email: "member@example.test", password_hash: "test", roles: ["customer"],
  });
  const session = await createSession(env.AUTH_DB, {
    user_id: user.id, tenant_id: user.tenant_id, roles: user.roles, ttlSeconds: 120,
  });
  const token = await signSession({
    sub: user.id, tenant_id: user.tenant_id, sid: session.id, roles: user.roles,
    exp: Math.floor(Date.now() / 1000) + 120,
  }, env.JWT_SIGNING_SECRET!);
  await saveSetupCredential(env.AUTH_DB, env.SETUP_VAULT_KEY, "tenant-b", user.id, "openai", "other-workspace-key");
  await saveSetupCredential(env.AUTH_DB, env.SETUP_VAULT_KEY, user.tenant_id, "another-user", "openai", "other-user-key");
  await saveSetupCredential(env.AUTH_DB, env.SETUP_VAULT_KEY, user.tenant_id, user.id, "openai", "own-private-key");

  const provider = vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, options) => {
    expect(new Headers(options?.headers).get("authorization")).toBe("Bearer own-private-key");
    expect(options?.redirect).toBe("manual");
    return Response.json({ choices: [{ message: { content: "workspace answer" } }] });
  });
  try {
    const response = await app.request("/council/chat", {
      method: "POST", headers: { "content-type": "application/json", cookie: "session=" + token },
      body: JSON.stringify({ message: "hello", members: [{ id: "model", provider: "openai", model: "test" }] }),
    }, env);
    const output = await response.text();
    expect(response.status).toBe(200);
    expect(provider).toHaveBeenCalledTimes(1);
    expect(output).toContain("workspace answer");
    expect(output).not.toContain("own-private-key");
  } finally {
    provider.mockRestore();
  }
});

describe("POST /council/complete", () => {
  const post = (env: Env, key: string, member: unknown = MEMBERS[0]) =>
    app.request("/council/complete", { method: "POST", headers: { "Content-Type": "application/json", "X-Api-Key": key }, body: JSON.stringify({ member, system: "s", prompt: "p" }) }, env);
  const withAdmin = async (env: Env) => {
    await createApiKey(env.AUTH_DB, { tenant_id: "tenant-a", key_hash: await hashApiKey("platform"), label: "platform", roles: ["admin"] });
    return env;
  };

  it("is for platform admins only", async () => {
    expect((await post(await OPENAI_ENVELOPE_AI_ENV(new FakeD1()), CUSTOMER_KEY)).status).toBe(403);
  });
  it("answers with the chosen model and room for whole files", async () => {
    let sent: any;
    const env = { ...(await TEST_ENV(new FakeD1())), AI: { run: async (_m: string, b: unknown) => ((sent = b), { choices: [{ message: { content: "code" } }] }) } } as unknown as Env;
    const res = await post(await withAdmin(env), "platform");
    expect(await res.json()).toEqual({ text: "code", model: "@cf/test/alpha" });
    expect(sent.max_tokens).toBe(16384);
  });
  it("never answers from the mock, a retired model or an unknown provider", async () => {
    const env = await withAdmin(await TEST_ENV(new FakeD1()));
    expect((await post(env, "platform")).status).toBe(503);
    expect((await post(env, "platform", { id: "x", provider: "workers_ai", model: "@cf/moonshotai/kimi-k2.6" })).status).toBe(422);
    expect((await post(env, "platform", { id: "x", provider: "elsewhere", model: "y" })).status).toBe(400);
  });
});
