import { Hono } from "hono";
import {
  CompileError,
  RunError,
  compileWorkflow,
  controlStatus,
  evaluatePolicy,
  executeRun,
  listAudit,
  writeAudit,
  type CompiledWorkflow,
} from "./engine";
import { CONTROLS, DEFAULT_SYSTEM_PROMPT, POLICIES, REASONERS, WORKFLOW_DOCUMENTS } from "./data";
import type { Env } from "./env";
import { rateLimit } from "../../shared/rate-limit";

const WORKFLOWS = new Map<string, CompiledWorkflow>(
  WORKFLOW_DOCUMENTS.map((doc) => {
    const workflow = compileWorkflow(doc);
    return [workflow.id, workflow];
  })
);

const app = new Hono<{ Bindings: Env }>();
app.use("*", rateLimit());

app.get("/health", (c) => c.json({ service: "worker", status: "ok" }));

app.post("/workflows/compile", async (c) => {
  let document: unknown;
  try {
    document = await c.req.json();
  } catch {
    return c.json({ detail: "body must be a JSON DSL document" }, 400);
  }
  try {
    const workflow = compileWorkflow(document);
    return c.json({ compiled: true, workflow });
  } catch (error) {
    if (error instanceof CompileError) return c.json({ detail: { errors: error.errors } }, 422);
    throw error;
  }
});

app.get("/workflows", (c) => c.json([...WORKFLOWS.values()]));

app.get("/workflows/:id", (c) => {
  const workflow = WORKFLOWS.get(c.req.param("id"));
  return workflow ? c.json(workflow) : c.json({ detail: `no workflow '${c.req.param("id")}'` }, 404);
});

app.get("/policies", (c) => c.json(Object.values(POLICIES)));

app.get("/policies/:id", (c) => {
  const policy = POLICIES[c.req.param("id")];
  return policy ? c.json(policy) : c.json({ detail: `no policy '${c.req.param("id")}'` }, 404);
});

app.get("/reasoners", (c) => {
  return c.json(
    Object.values(REASONERS).map((config) => ({
      ...config,
      provider: config.provider ?? c.env.BASYRIX_LLM_PROVIDER ?? "workers_ai",
      model: config.model ?? c.env.BASYRIX_LLM_MODEL ?? "@cf/ibm-granite/granite-4.0-h-micro",
    }))
  );
});

app.get("/reasoners/:ref", (c) => {
  const ref = c.req.param("ref");
  const config = REASONERS[ref] ?? { policy_ref: ref, system_prompt: DEFAULT_SYSTEM_PROMPT, max_tokens: 2048 };
  return c.json({
    ...config,
    provider: config.provider ?? c.env.BASYRIX_LLM_PROVIDER ?? "workers_ai",
    model: config.model ?? c.env.BASYRIX_LLM_MODEL ?? "@cf/ibm-granite/granite-4.0-h-micro",
  });
});

app.post("/decisions", async (c) => {
  const body = await c.req.json();
  if (!body.policy_ref || typeof body.context !== "object" || body.context === null) {
    return c.json({ detail: "policy_ref and context are required" }, 400);
  }
  const decision = evaluatePolicy(POLICIES, body.policy_ref, body.context);
  const record = await writeAudit(c.env.AUDIT_DB, {
    workflow_id: body.workflow_id ?? null,
    policy_id: decision.policy_id,
    policy_version: decision.policy_version,
    result: decision.result,
    log_fields: { context: body.context, reason: decision.reason },
  });
  return c.json({ ...decision, audit_id: record.audit_id });
});

app.post("/runs", async (c) => {
  const body = await c.req.json();
  if ((body.workflow_id === undefined) === (body.workflow === undefined)) {
    return c.json({ detail: "supply exactly one of workflow_id or workflow" }, 400);
  }
  let workflow: CompiledWorkflow;
  if (body.workflow_id !== undefined) {
    const stored = WORKFLOWS.get(body.workflow_id);
    if (!stored) return c.json({ detail: `no workflow '${body.workflow_id}'` }, 404);
    workflow = stored;
  } else {
    try {
      workflow = compileWorkflow(body.workflow);
    } catch (error) {
      if (error instanceof CompileError) return c.json({ detail: { errors: error.errors } }, 422);
      throw error;
    }
  }
  try {
    const run = await executeRun(
      c.env,
      POLICIES,
      REASONERS,
      DEFAULT_SYSTEM_PROMPT,
      workflow,
      body.trigger_event ?? {},
      body.reason_outputs ?? {}
    );
    return c.json(run);
  } catch (error) {
    if (error instanceof RunError) return c.json({ detail: error.message }, 422);
    throw error;
  }
});

app.get("/audit", async (c) => {
  const records = await listAudit(c.env.AUDIT_DB, {
    workflow_id: c.req.query("workflow_id"),
    policy_id: c.req.query("policy_id"),
  });
  return c.json(records);
});

app.get("/compliance", async (c) => {
  const report = await Promise.all(Object.values(CONTROLS).map((control) => controlStatus(c.env.AUDIT_DB, control)));
  return c.json(report);
});

app.get("/compliance/:id", async (c) => {
  const control = CONTROLS[c.req.param("id")];
  if (!control) return c.json({ detail: `no control '${c.req.param("id")}'` }, 404);
  return c.json(await controlStatus(c.env.AUDIT_DB, control));
});

// Anything the API doesn't claim falls through to the static app/ bundle
// (Decision Engine canvas + Hyper-Automation designer).
app.notFound((c) => c.env.ASSETS.fetch(c.req.raw));

export default app;
