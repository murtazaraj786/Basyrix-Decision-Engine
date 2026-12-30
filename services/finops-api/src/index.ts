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
import {
  normalizeAzureFocusBatch,
  normalizeAzureFocusRecord,
  normalizeGcpFocusBatch,
  normalizeGcpFocusRecord,
} from "./focus-adapters";
import {
  FocusValidationError,
  SUPPORTED_FOCUS_VERSIONS,
  normalizeFocusBatch,
  normalizeFocusRecord,
  type FocusDecisionContext,
} from "./focus";
import type { Env } from "./env";
import { rateLimit } from "../../shared/rate-limit";

const WORKFLOWS = new Map<string, CompiledWorkflow>(
  WORKFLOW_DOCUMENTS.map((doc) => {
    const workflow = compileWorkflow(doc);
    return [workflow.id, workflow];
  })
);

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function writeFocusDecision(
  db: D1Database,
  focus: FocusDecisionContext,
  policyRef: string,
  workflowId: string
): Promise<Record<string, unknown>> {
  const decision = evaluatePolicy(POLICIES, policyRef, { trigger: { focus } });
  const audit = await writeAudit(db, {
    workflow_id: workflowId,
    policy_id: decision.policy_id,
    policy_version: decision.policy_version,
    result: decision.result,
    log_fields: { focus, reason: decision.reason },
  });
  return { focus, decision, audit_id: audit.audit_id };
}

const app = new Hono<{ Bindings: Env }>();
app.use("*", rateLimit());

app.get("/health", (c) => c.json({ service: "finops-api", status: "ok" }));

app.get("/focus", (c) =>
  c.json({
    schema: "FinOps Open Cost and Usage Specification",
    supported_versions: SUPPORTED_FOCUS_VERSIONS,
    profile: "basyrix-focus-cost-usage-v1",
    adapters: {
      azure: {
        source: "Azure Cost Management FOCUS export",
        transport: "Azure Storage CSV or Parquet",
        routes: ["POST /focus/azure/normalize", "POST /focus/azure/evaluate"],
      },
      gcp: {
        source: "Google Cloud Billing FOCUS usage cost export",
        transport: "BigQuery immutable linked dataset",
        routes: ["POST /focus/gcp/normalize", "POST /focus/gcp/evaluate"],
      },
    },
    routes: [
      "POST /focus/normalize",
      "POST /focus/evaluate",
      "POST /focus/azure/normalize",
      "POST /focus/azure/evaluate",
      "POST /focus/gcp/normalize",
      "POST /focus/gcp/evaluate",
    ],
    conformance_note: "Basyrix validates its ingestion profile; this endpoint is not a full FOCUS conformance validator.",
  })
);

app.post("/focus/normalize", async (c) => {
  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ detail: "body must be JSON" }, 400);
  }
  if (!isJsonObject(body) || typeof body.focus_version !== "string" || !("records" in body)) {
    return c.json({ detail: "focus_version and records are required" }, 400);
  }

  try {
    return c.json(normalizeFocusBatch(body.records, body.focus_version));
  } catch (error) {
    if (error instanceof FocusValidationError) return c.json({ detail: { errors: error.issues } }, 422);
    throw error;
  }
});

app.post("/focus/evaluate", async (c) => {
  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ detail: "body must be JSON" }, 400);
  }
  if (!isJsonObject(body) || typeof body.focus_version !== "string" || !("record" in body)) {
    return c.json({ detail: "focus_version and record are required" }, 400);
  }
  if (body.policy_ref !== undefined && typeof body.policy_ref !== "string") {
    return c.json({ detail: "policy_ref must be a string when supplied" }, 400);
  }

  try {
    const focus = normalizeFocusRecord(body.record, body.focus_version);
    const result = await writeFocusDecision(
      c.env.AUDIT_DB,
      focus,
      body.policy_ref ?? "governance.finops.focus_cost_ownership_v1",
      "focus-direct-evaluation"
    );
    return c.json(result);
  } catch (error) {
    if (error instanceof FocusValidationError) return c.json({ detail: { errors: error.issues } }, 422);
    throw error;
  }
});

app.post("/focus/azure/normalize", async (c) => {
  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ detail: "body must be JSON" }, 400);
  }
  if (!isJsonObject(body) || typeof body.focus_version !== "string" || !("records" in body)) {
    return c.json({ detail: "focus_version and records are required" }, 400);
  }
  try {
    return c.json(normalizeAzureFocusBatch(body.records, body.focus_version));
  } catch (error) {
    if (error instanceof FocusValidationError) return c.json({ detail: { errors: error.issues } }, 422);
    throw error;
  }
});

app.post("/focus/azure/evaluate", async (c) => {
  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ detail: "body must be JSON" }, 400);
  }
  if (!isJsonObject(body) || typeof body.focus_version !== "string" || !("record" in body)) {
    return c.json({ detail: "focus_version and record are required" }, 400);
  }
  if (body.policy_ref !== undefined && typeof body.policy_ref !== "string") {
    return c.json({ detail: "policy_ref must be a string when supplied" }, 400);
  }
  try {
    const focus = normalizeAzureFocusRecord(body.record, body.focus_version);
    return c.json(
      await writeFocusDecision(
        c.env.AUDIT_DB,
        focus,
        body.policy_ref ?? "governance.finops.focus_cost_ownership_v1",
        "focus-azure-evaluation"
      )
    );
  } catch (error) {
    if (error instanceof FocusValidationError) return c.json({ detail: { errors: error.issues } }, 422);
    throw error;
  }
});

app.post("/focus/gcp/normalize", async (c) => {
  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ detail: "body must be JSON" }, 400);
  }
  if (!isJsonObject(body) || typeof body.focus_version !== "string" || !("records" in body)) {
    return c.json({ detail: "focus_version and records are required" }, 400);
  }
  try {
    return c.json(normalizeGcpFocusBatch(body.records, body.focus_version));
  } catch (error) {
    if (error instanceof FocusValidationError) return c.json({ detail: { errors: error.issues } }, 422);
    throw error;
  }
});

app.post("/focus/gcp/evaluate", async (c) => {
  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ detail: "body must be JSON" }, 400);
  }
  if (!isJsonObject(body) || typeof body.focus_version !== "string" || !("record" in body)) {
    return c.json({ detail: "focus_version and record are required" }, 400);
  }
  if (body.policy_ref !== undefined && typeof body.policy_ref !== "string") {
    return c.json({ detail: "policy_ref must be a string when supplied" }, 400);
  }
  try {
    const focus = normalizeGcpFocusRecord(body.record, body.focus_version);
    return c.json(
      await writeFocusDecision(
        c.env.AUDIT_DB,
        focus,
        body.policy_ref ?? "governance.finops.focus_cost_ownership_v1",
        "focus-gcp-evaluation"
      )
    );
  } catch (error) {
    if (error instanceof FocusValidationError) return c.json({ detail: { errors: error.issues } }, 422);
    throw error;
  }
});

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
      workflow = compileWorkflow({ workflow: body.workflow });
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

export default app;
