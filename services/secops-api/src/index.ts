import { Hono } from "hono";
import type { Context } from "hono";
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
import { authenticate, enforceTenant, requireSurfaceAccess, tenantFilter } from "../../shared/auth";
import type { AuthContext, Action } from "../../shared/auth";
import { buildSocMonitorWorkflowResult, pushToSocMonitor } from "./soc-monitor-bridge";
import { buildEscalationQuery, requestCouncilEscalation } from "./council-bridge";

const WORKFLOWS = new Map<string, CompiledWorkflow>(
  WORKFLOW_DOCUMENTS.map((doc) => {
    const workflow = compileWorkflow(doc);
    return [workflow.id, workflow];
  })
);

const app = new Hono<{ Bindings: Env }>();

/** Mirrors the shared Action vocabulary rather than redeclaring read/write, so a new action
 * (see SURFACE_ACTIONS in services/shared/auth/permissions.ts) is usable here without an edit. */
type AccessNeed = Action;

async function requireSecOpsAccess(c: Context<{ Bindings: Env }>, need: AccessNeed): Promise<AuthContext | Response> {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  const accessError = requireSurfaceAccess(c, auth, "secops", need);
  return accessError ?? auth;
}

app.get("/health", (c) => c.json({ service: "secops-api", status: "ok" }));

// Deliberately "read" even though this is a POST that does caller-controlled work (parsing and
// validating an arbitrary workflow document): it persists nothing, and it backs the automation
// designer's "Simulate" button (app/automation.html), which read-only demo/atlas accounts are
// meant to be able to use -- that's most of what a demo account is for. It was briefly raised to
// "write" to stop anonymous CPU burn, but the `guest` role no longer has any secops access at all
// (see the MATRIX in services/shared/auth/permissions.ts), so this is already unreachable without
// an account; the remaining callers are authenticated, attributable, and rate-limitable.
app.post("/workflows/compile", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;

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

app.get("/workflows", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  return c.json([...WORKFLOWS.values()]);
});

app.get("/workflows/:id", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  const workflow = WORKFLOWS.get(c.req.param("id"));
  return workflow ? c.json(workflow) : c.json({ detail: `no workflow '${c.req.param("id")}'` }, 404);
});

app.get("/policies", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  return c.json(Object.values(POLICIES));
});

app.get("/policies/:id", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  const policy = POLICIES[c.req.param("id")];
  return policy ? c.json(policy) : c.json({ detail: `no policy '${c.req.param("id")}'` }, 404);
});

app.get("/reasoners", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  return c.json(
    Object.values(REASONERS).map((config) => ({
      ...config,
      provider: config.provider ?? c.env.BASYRIX_LLM_PROVIDER ?? "workers_ai",
      model: config.model ?? c.env.BASYRIX_LLM_MODEL ?? "@cf/meta/llama-3.1-8b-instruct-fast",
    }))
  );
});

app.get("/reasoners/:ref", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  const ref = c.req.param("ref");
  const config = REASONERS[ref] ?? { policy_ref: ref, system_prompt: DEFAULT_SYSTEM_PROMPT, max_tokens: 2048 };
  return c.json({
    ...config,
    provider: config.provider ?? c.env.BASYRIX_LLM_PROVIDER ?? "workers_ai",
    model: config.model ?? c.env.BASYRIX_LLM_MODEL ?? "@cf/meta/llama-3.1-8b-instruct-fast",
  });
});

app.post("/decisions", async (c) => {
  const auth = await requireSecOpsAccess(c, "write");
  if (auth instanceof Response) return auth;

  const body = await c.req.json();
  if (!body.policy_ref || typeof body.context !== "object" || body.context === null) {
    return c.json({ detail: "policy_ref and context are required" }, 400);
  }
  const tenantError = enforceTenant(c, auth, body.context);
  if (tenantError) return tenantError;

  const context = { ...body.context, tenant_id: auth.tenant_id, correlation_id: auth.correlation_id };
  const decision = evaluatePolicy(POLICIES, body.policy_ref, context);
  const record = await writeAudit(c.env.AUDIT_DB, {
    workflow_id: body.workflow_id ?? null,
    policy_id: decision.policy_id,
    policy_version: decision.policy_version,
    result: decision.result,
    log_fields: { context, reason: decision.reason, auth: { tenant_id: auth.tenant_id, subject: auth.subject } },
  }, auth.tenant_id);
  return c.json({ ...decision, audit_id: record.audit_id, tenant_id: auth.tenant_id, correlation_id: auth.correlation_id });
});

// "execute" rather than "write": running a workflow and editing one are different authorities,
// and a CI/automation credential usually wants exactly one of them. A role with secops write still
// gets this automatically (write expands to every action on the surface), so this only narrows
// what a *scoped API key* can do -- see SURFACE_ACTIONS in services/shared/auth/permissions.ts.
app.post("/runs", async (c) => {
  const auth = await requireSecOpsAccess(c, "execute");
  if (auth instanceof Response) return auth;

  const body = await c.req.json();
  if ((body.workflow_id === undefined) === (body.workflow === undefined)) {
    return c.json({ detail: "supply exactly one of workflow_id or workflow" }, 400);
  }
  const tenantError = enforceTenant(c, auth, body.trigger_event);
  if (tenantError) return tenantError;

  let workflow: CompiledWorkflow;
  if (body.workflow_id !== undefined) {
    const stored = WORKFLOWS.get(body.workflow_id);
    if (!stored) return c.json({ detail: `no workflow '${body.workflow_id}'` }, 404);
    workflow = stored;
  } else {
    try {
      workflow = compileWorkflow({ workflow: body.workflow });
    } catch (error) {
      if (error instanceof CompileError) return c.json({ detail: { errors: error.errors } }, 422);
      throw error;
    }
  }
  const startedAt = new Date();
  const triggerEvent = {
    ...(typeof body.trigger_event === "object" && body.trigger_event !== null ? body.trigger_event : {}),
    tenant_id: auth.tenant_id,
    correlation_id: auth.correlation_id,
  };
  try {
    const run = await executeRun(
      c.env,
      POLICIES,
      REASONERS,
      DEFAULT_SYSTEM_PROMPT,
      workflow,
      triggerEvent,
      body.reason_outputs ?? {}
    );
    const sourceEventId = typeof triggerEvent.id === "string" ? triggerEvent.id : auth.correlation_id;
    const socResult = buildSocMonitorWorkflowResult(workflow, run, startedAt, new Date(), sourceEventId, {
      tenant_id: auth.tenant_id,
      correlation_id: auth.correlation_id,
    });
    try {
      c.executionCtx.waitUntil(pushToSocMonitor(c.env, socResult));
    } catch {
      // no ExecutionContext available (e.g. some test harnesses) -- fire and forget without waitUntil
      void pushToSocMonitor(c.env, socResult);
    }

    let councilEscalation = null;
    if (run.halted && c.env.COUNCIL_API_URL) {
      const query = buildEscalationQuery(workflow, run, triggerEvent);
      councilEscalation = await requestCouncilEscalation(c.env, query);
    }

    const responseBody = { ...run, tenant_id: auth.tenant_id, correlation_id: auth.correlation_id };
    return c.json(councilEscalation ? { ...responseBody, council_escalation: councilEscalation } : responseBody);
  } catch (error) {
    if (error instanceof RunError) return c.json({ detail: error.message }, 422);
    throw error;
  }
});

app.get("/audit", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  const records = await listAudit(c.env.AUDIT_DB, {
    workflow_id: c.req.query("workflow_id"),
    policy_id: c.req.query("policy_id"),
    tenant_id: tenantFilter(auth),
  });
  return c.json(records);
});

app.get("/compliance", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  const now = new Date();
  const report = await Promise.all(Object.values(CONTROLS).map((control) => controlStatus(c.env.AUDIT_DB, control, now, tenantFilter(auth))));
  return c.json({ tenant_id: auth.tenant_id, controls: report });
});

app.get("/compliance/:id", async (c) => {
  const auth = await requireSecOpsAccess(c, "read");
  if (auth instanceof Response) return auth;
  const control = CONTROLS[c.req.param("id")];
  if (!control) return c.json({ detail: `no control '${c.req.param("id")}'` }, 404);
  return c.json({ tenant_id: auth.tenant_id, control: await controlStatus(c.env.AUDIT_DB, control, new Date(), tenantFilter(auth)) });
});

export default app;
