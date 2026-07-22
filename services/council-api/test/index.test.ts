import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import type { Env } from "../src/env";

const TEST_ENV = (db: FakeD1): Env => ({ COUNCIL_DB: db as unknown as D1Database }) as Env;

const MEMBERS = [
  { id: "alpha", provider: "workers_ai", model: "@cf/test/alpha" },
  { id: "beta", provider: "workers_ai", model: "@cf/test/beta" },
];
const CHAIRMAN = { id: "chair", provider: "workers_ai", model: "@cf/test/chair" };

describe("GET /health", () => {
  it("reports ok", async () => {
    const res = await app.request("/health", {}, TEST_ENV(new FakeD1()));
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
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: "Should we isolate host-42?", members: MEMBERS, chairman: CHAIRMAN, gate_policy_ref: "governance.council.auto_publish_v1" }),
      },
      TEST_ENV(db)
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
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ members: MEMBERS, chairman: CHAIRMAN }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("includes the verification stage in the returned record", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/council/deliberate",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query: "test query", members: MEMBERS, chairman: CHAIRMAN }) },
      TEST_ENV(db)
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
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query: "test query",
          members: MEMBERS,
          chairman: CHAIRMAN,
          api_keys: { anthropic: "sk-test-should-not-be-stored" },
        }),
      },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(JSON.stringify(body)).not.toContain("sk-test-should-not-be-stored");
  });
});

describe("GET /council/sessions/:id", () => {
  it("retrieves a previously-run deliberation", async () => {
    const db = new FakeD1();
    const runRes = await app.request(
      "/council/deliberate",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query: "test query", members: MEMBERS, chairman: CHAIRMAN }) },
      TEST_ENV(db)
    );
    const { session_id } = await runRes.json();
    const getRes = await app.request(`/council/sessions/${session_id}`, {}, TEST_ENV(db));
    expect(getRes.status).toBe(200);
    const body = await getRes.json();
    expect(body.query).toBe("test query");
  });

  it("404s for an unknown session id", async () => {
    const res = await app.request("/council/sessions/does-not-exist", {}, TEST_ENV(new FakeD1()));
    expect(res.status).toBe(404);
  });
});

describe("GET/POST /council/chat", () => {
  it("creates the shared thread on first access", async () => {
    const db = new FakeD1();
    const res = await app.request("/council/chat", {}, TEST_ENV(db));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.thread_id).toBe("main");
    expect(body.messages).toEqual([]);
  });

  it("posts a message and gets every member's reply, visible on the next GET", async () => {
    const db = new FakeD1();
    const postRes = await app.request(
      "/council/chat",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ message: "hello council", members: MEMBERS }) },
      TEST_ENV(db)
    );
    expect(postRes.status).toBe(200);
    const posted = await postRes.json();
    expect(posted.messages).toHaveLength(3);

    const getRes = await app.request("/council/chat", {}, TEST_ENV(db));
    const fetched = await getRes.json();
    expect(fetched.messages).toHaveLength(3);
  });

  it("rejects a request missing a message", async () => {
    const res = await app.request(
      "/council/chat",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ members: MEMBERS }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("does not persist api_keys into the thread", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/council/chat",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "hi", members: MEMBERS, api_keys: { anthropic: "sk-test-should-not-be-stored" } }),
      },
      TEST_ENV(db)
    );
    const body = await res.json();
    expect(JSON.stringify(body)).not.toContain("sk-test-should-not-be-stored");
  });
});

describe("GET /workspaces/main", () => {
  it("creates the shared workspace on first access and returns the same one thereafter", async () => {
    const db = new FakeD1();
    const first = await app.request("/workspaces/main", {}, TEST_ENV(db));
    expect(first.status).toBe(200);
    const firstBody = await first.json();
    expect(firstBody.workspace_id).toBe("main");

    await app.request(
      "/workspaces/main/tasks",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ title: "shared task" }) },
      TEST_ENV(db)
    );
    const second = await app.request("/workspaces/main", {}, TEST_ENV(db));
    const secondBody = await second.json();
    expect(secondBody.tasks).toHaveLength(1);
  });
});

describe("workspaces", () => {
  it("creates and retrieves a workspace", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/workspaces",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "Incident 42", participants: ["alice"] }) },
      TEST_ENV(db)
    );
    expect(createRes.status).toBe(200);
    const ws = await createRes.json();
    const getRes = await app.request(`/workspaces/${ws.workspace_id}`, {}, TEST_ENV(db));
    expect(getRes.status).toBe(200);
  });

  it("adds context and a task, then updates the task", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/workspaces",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "test", participants: [] }) },
      TEST_ENV(db)
    );
    const ws = await createRes.json();

    const ctxRes = await app.request(
      `/workspaces/${ws.workspace_id}/context`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ type: "note", content: "hello", added_by: "alice" }) },
      TEST_ENV(db)
    );
    expect(ctxRes.status).toBe(200);

    const taskRes = await app.request(
      `/workspaces/${ws.workspace_id}/tasks`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ title: "Isolate host-42" }) },
      TEST_ENV(db)
    );
    expect(taskRes.status).toBe(200);
    const withTask = await taskRes.json();
    const taskId = withTask.tasks[0].id;

    const patchRes = await app.request(
      `/workspaces/${ws.workspace_id}/tasks/${taskId}`,
      { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status: "done" }) },
      TEST_ENV(db)
    );
    expect(patchRes.status).toBe(200);
    const patched = await patchRes.json();
    expect(patched.tasks[0].status).toBe("done");
  });

  it("404s adding a task to an unknown workspace", async () => {
    const res = await app.request(
      "/workspaces/does-not-exist/tasks",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ title: "x" }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(404);
  });

  it("decomposes a goal into tasks via the council", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/workspaces",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "test", participants: [] }) },
      TEST_ENV(db)
    );
    const ws = await createRes.json();
    const res = await app.request(
      `/workspaces/${ws.workspace_id}/decompose`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ goal: "Respond to host-42", members: MEMBERS, chairman: CHAIRMAN }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.workspace.tasks.length).toBeGreaterThan(0);
    expect(body.session.session_id).toBeDefined();
  });
});
