import { Hono } from "hono";
import { runCouncil, writeSession, getSession, CouncilError, type RunCouncilOptions } from "./council";
import { createWorkspace, getWorkspace, addContext, addTask, updateTask, decomposeGoal, WorkspaceError } from "./workspace";
import { POLICIES, DEFAULT_MEMBERS, DEFAULT_CHAIRMAN } from "./data";
import type { Env } from "./env";

const app = new Hono<{ Bindings: Env }>();

app.get("/health", (c) => c.json({ service: "council-api", status: "ok" }));

app.get("/policies", (c) => c.json(Object.values(POLICIES)));

app.post("/council/deliberate", async (c) => {
  const body = await c.req.json();
  if (typeof body.query !== "string" || !body.query.trim()) {
    return c.json({ detail: "query is required" }, 400);
  }
  const options: RunCouncilOptions = {
    members: Array.isArray(body.members) && body.members.length > 0 ? body.members : DEFAULT_MEMBERS,
    chairman: body.chairman ?? DEFAULT_CHAIRMAN,
    query: body.query,
    policies: POLICIES,
    gatePolicyRef: body.gate_policy_ref,
    env: c.env,
  };
  try {
    const record = await runCouncil(options);
    await writeSession(c.env.COUNCIL_DB, record);
    return c.json(record);
  } catch (error) {
    if (error instanceof CouncilError) return c.json({ detail: error.message }, 422);
    throw error;
  }
});

app.get("/council/sessions/:id", async (c) => {
  const record = await getSession(c.env.COUNCIL_DB, c.req.param("id"));
  return record ? c.json(record) : c.json({ detail: `no session '${c.req.param("id")}'` }, 404);
});

app.post("/workspaces", async (c) => {
  const body = await c.req.json();
  if (typeof body.name !== "string" || !body.name.trim()) {
    return c.json({ detail: "name is required" }, 400);
  }
  const ws = await createWorkspace(c.env.COUNCIL_DB, { name: body.name, participants: body.participants ?? [] });
  return c.json(ws);
});

app.get("/workspaces/:id", async (c) => {
  const ws = await getWorkspace(c.env.COUNCIL_DB, c.req.param("id"));
  return ws ? c.json(ws) : c.json({ detail: `no workspace '${c.req.param("id")}'` }, 404);
});

app.post("/workspaces/:id/context", async (c) => {
  const body = await c.req.json();
  try {
    const ws = await addContext(c.env.COUNCIL_DB, c.req.param("id"), {
      type: body.type ?? "note",
      content: body.content,
      added_by: body.added_by,
    });
    return c.json(ws);
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.post("/workspaces/:id/tasks", async (c) => {
  const body = await c.req.json();
  try {
    const ws = await addTask(c.env.COUNCIL_DB, c.req.param("id"), { title: body.title, assigned_to: body.assigned_to });
    return c.json(ws);
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.patch("/workspaces/:id/tasks/:taskId", async (c) => {
  const body = await c.req.json();
  try {
    const ws = await updateTask(c.env.COUNCIL_DB, c.req.param("id"), c.req.param("taskId"), {
      status: body.status,
      assigned_to: body.assigned_to,
    });
    return c.json(ws);
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.post("/workspaces/:id/decompose", async (c) => {
  const body = await c.req.json();
  if (typeof body.goal !== "string" || !body.goal.trim()) {
    return c.json({ detail: "goal is required" }, 400);
  }
  try {
    const result = await decomposeGoal(c.env.COUNCIL_DB, c.req.param("id"), {
      goal: body.goal,
      members: Array.isArray(body.members) && body.members.length > 0 ? body.members : DEFAULT_MEMBERS,
      chairman: body.chairman ?? DEFAULT_CHAIRMAN,
      env: c.env,
    });
    return c.json(result);
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    if (error instanceof CouncilError) return c.json({ detail: error.message }, 422);
    throw error;
  }
});

export default app;
