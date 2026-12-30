import { Hono } from "hono";
import {
  listWorkflows,
  createWorkflow,
  getWorkflow,
  updateWorkflow,
  deleteWorkflow,
  addRun,
  listRuns,
  StoreError,
} from "./store";
import type { Env } from "./env";
import { authenticate, requireSurfaceAccess, tenantFilter, type Action } from "../../shared/auth";
import type { AuthContext } from "../../shared/auth";
import { rateLimit } from "../../shared/rate-limit";

const app = new Hono<{ Bindings: Env; Variables: { auth: AuthContext } }>();
app.use("*", rateLimit());

app.get("/health", (c) => c.json({ service: "automations-api", status: "ok" }));

app.use("*", async (c, next) => {
  if (c.req.method === "OPTIONS") {
    await next();
    return;
  }
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  // Running a saved automation is a different authority from editing one -- see SURFACE_ACTIONS in
  // services/shared/auth/permissions.ts. Roles with automation write still get it automatically;
  // this exists so a scoped API key can be run-only.
  const isRun = c.req.method === "POST" && /^\/automations\/[^/]+\/runs$/.test(c.req.path);
  const need: Action = isRun ? "execute" : c.req.method === "GET" ? "read" : "write";
  const accessError = requireSurfaceAccess(c, auth, "automation", need);
  if (accessError) return accessError;
  c.set("auth", auth);
  await next();
});

app.get("/automations", async (c) => c.json(await listWorkflows(c.env.AUTOMATIONS_DB, tenantFilter(c.get("auth")))));

app.post("/automations", async (c) => {
  const body = await c.req.json();
  if (typeof body.name !== "string" || !body.name.trim()) {
    return c.json({ detail: "name is required" }, 400);
  }
  if (body.workflow === undefined) {
    return c.json({ detail: "workflow is required" }, 400);
  }
  const saved = await createWorkflow(c.env.AUTOMATIONS_DB, {
    name: body.name,
    trigger_event: typeof body.trigger_event === "string" ? body.trigger_event : "{}",
    workflow: body.workflow,
  }, c.get("auth").tenant_id);
  return c.json(saved);
});

app.get("/automations/:id", async (c) => {
  const wf = await getWorkflow(c.env.AUTOMATIONS_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  return wf ? c.json(wf) : c.json({ detail: `no saved workflow '${c.req.param("id")}'` }, 404);
});

app.put("/automations/:id", async (c) => {
  const body = await c.req.json();
  try {
    const updated = await updateWorkflow(c.env.AUTOMATIONS_DB, c.req.param("id"), {
      name: body.name,
      trigger_event: body.trigger_event,
      workflow: body.workflow,
    }, tenantFilter(c.get("auth")));
    return c.json(updated);
  } catch (error) {
    if (error instanceof StoreError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.delete("/automations/:id", async (c) => {
  try {
    await deleteWorkflow(c.env.AUTOMATIONS_DB, c.req.param("id"), tenantFilter(c.get("auth")));
    return c.json({ deleted: true });
  } catch (error) {
    if (error instanceof StoreError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.post("/automations/:id/runs", async (c) => {
  const body = await c.req.json();
  if (typeof body.summary !== "string" || !body.summary.trim()) {
    return c.json({ detail: "summary is required" }, 400);
  }
  try {
    const run = await addRun(c.env.AUTOMATIONS_DB, c.req.param("id"), {
      halted: Boolean(body.halted),
      summary: body.summary,
    }, tenantFilter(c.get("auth")));
    return c.json(run);
  } catch (error) {
    if (error instanceof StoreError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.get("/automations/:id/runs", async (c) => {
  try {
    return c.json(await listRuns(c.env.AUTOMATIONS_DB, c.req.param("id"), tenantFilter(c.get("auth"))));
  } catch (error) {
    if (error instanceof StoreError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

export default app;
