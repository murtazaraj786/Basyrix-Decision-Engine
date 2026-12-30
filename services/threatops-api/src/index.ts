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
import {
  ASSET_CRITICALITY,
  createAsset,
  createWatchlistTerm,
  deleteAsset,
  deleteWatchlistTerm,
  getAsset,
  getFinding,
  ingestFinding,
  isValidAssetType,
  isValidFindingCategory,
  listAssets,
  listFindings,
  listWatchlistTerms,
  riskSummary,
  SEVERITY_TIERS,
  type AssetCriticality,
} from "./threat-intel";
import { CONNECTORS, runAllConnectors, runConnector } from "./connectors/registry";
import { correlateLeakedCredential } from "./correlation/entra-signin";
import { enrichCve } from "./enrichment/cve-enrichment";
import { rateLimit } from "../../shared/rate-limit";

const WORKFLOWS = new Map<string, CompiledWorkflow>(
  WORKFLOW_DOCUMENTS.map((doc) => {
    const workflow = compileWorkflow(doc);
    return [workflow.id, workflow];
  })
);

const app = new Hono<{ Bindings: Env }>();
app.use("*", rateLimit());

app.get("/health", (c) => c.json({ service: "threatops-api", status: "ok" }));

// ---- Shared Decision Engine DSL routes (same shape as every other engine service) ----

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

// ---- ThreatOps-specific routes: customer asset inventory + findings ----

app.post("/assets", async (c) => {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body.tenant_id !== "string" || !body.tenant_id) {
    return c.json({ detail: "tenant_id is required" }, 400);
  }
  if (!isValidAssetType(body.type)) {
    return c.json({ detail: `type must be one of the supported asset types` }, 400);
  }
  if (typeof body.value !== "string" || !body.value) {
    return c.json({ detail: "value is required" }, 400);
  }
  const criticality: AssetCriticality = (ASSET_CRITICALITY as readonly string[]).includes(body.criticality)
    ? body.criticality
    : "medium";
  const asset = await createAsset(c.env.AUDIT_DB, {
    tenant_id: body.tenant_id,
    type: body.type,
    value: body.value,
    criticality,
    tags: Array.isArray(body.tags) ? body.tags : [],
  });
  return c.json(asset, 201);
});

app.get("/assets", async (c) => {
  const assets = await listAssets(c.env.AUDIT_DB, c.req.query("tenant_id"));
  return c.json(assets);
});

app.get("/assets/:id", async (c) => {
  const asset = await getAsset(c.env.AUDIT_DB, c.req.param("id"));
  return asset ? c.json(asset) : c.json({ detail: `no asset '${c.req.param("id")}'` }, 404);
});

app.delete("/assets/:id", async (c) => {
  const deleted = await deleteAsset(c.env.AUDIT_DB, c.req.param("id"));
  return deleted ? c.json({ deleted: true }) : c.json({ detail: `no asset '${c.req.param("id")}'` }, 404);
});

app.post("/findings/ingest", async (c) => {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body.tenant_id !== "string" || !body.tenant_id) {
    return c.json({ detail: "tenant_id is required" }, 400);
  }
  if (!isValidFindingCategory(body.category)) {
    return c.json({ detail: "category must be one of the supported finding categories" }, 400);
  }
  if (!body.source || typeof body.source.type !== "string" || typeof body.source.name !== "string") {
    return c.json({ detail: "source: { type, name } is required" }, 400);
  }
  if (!body.ai || typeof body.ai !== "object") {
    return c.json({ detail: "ai (AIAnalysis) is required — findings are ingested post-classification" }, 400);
  }
  if (!body.risk_factors || typeof body.risk_factors !== "object") {
    return c.json({ detail: "risk_factors is required" }, 400);
  }
  const finding = await ingestFinding(c.env.AUDIT_DB, {
    tenant_id: body.tenant_id,
    category: body.category,
    source: { type: body.source.type, name: body.source.name, collected_at: body.source.collected_at ?? new Date().toISOString() },
    raw_excerpt: typeof body.raw_excerpt === "string" ? body.raw_excerpt : null,
    ai: body.ai,
    risk_factors: body.risk_factors,
  });
  return c.json(finding, 201);
});

app.get("/findings", async (c) => {
  const tier = c.req.query("tier");
  const findings = await listFindings(c.env.AUDIT_DB, {
    tenant_id: c.req.query("tenant_id"),
    category: isValidFindingCategory(c.req.query("category")) ? (c.req.query("category") as any) : undefined,
    tier: (SEVERITY_TIERS as readonly string[]).includes(tier as string) ? (tier as any) : undefined,
  });
  return c.json(findings);
});

app.get("/findings/:id", async (c) => {
  const finding = await getFinding(c.env.AUDIT_DB, c.req.param("id"));
  return finding ? c.json(finding) : c.json({ detail: `no finding '${c.req.param("id")}'` }, 404);
});

app.get("/risk-summary", async (c) => {
  const summary = await riskSummary(c.env.AUDIT_DB, c.req.query("tenant_id"));
  return c.json(summary);
});

// ---- Watchlist (reputation protection) ----

app.post("/watchlist", async (c) => {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body.tenant_id !== "string" || !body.tenant_id) {
    return c.json({ detail: "tenant_id is required" }, 400);
  }
  if (typeof body.term !== "string" || !body.term.trim()) {
    return c.json({ detail: "term is required" }, 400);
  }
  const entry = await createWatchlistTerm(c.env.AUDIT_DB, {
    tenant_id: body.tenant_id,
    term: body.term,
    notes: typeof body.notes === "string" ? body.notes : null,
  });
  return c.json(entry, 201);
});

app.get("/watchlist", async (c) => {
  const terms = await listWatchlistTerms(c.env.AUDIT_DB, c.req.query("tenant_id"));
  return c.json(terms);
});

app.delete("/watchlist/:id", async (c) => {
  const deleted = await deleteWatchlistTerm(c.env.AUDIT_DB, c.req.param("id"));
  return deleted ? c.json({ deleted: true }) : c.json({ detail: `no watchlist term '${c.req.param("id")}'` }, 404);
});

// ---- First-party clearnet connectors (see src/connectors/) ----

app.get("/connectors", (c) => c.json(CONNECTORS.map((conn) => ({ id: conn.id, name: conn.name }))));

app.post("/connectors/run", async (c) => {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body.tenant_id !== "string" || !body.tenant_id) {
    return c.json({ detail: "tenant_id is required" }, 400);
  }
  const summaries = await runAllConnectors(c.env, body.tenant_id);
  return c.json(summaries);
});

app.post("/connectors/:id/run", async (c) => {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body.tenant_id !== "string" || !body.tenant_id) {
    return c.json({ detail: "tenant_id is required" }, 400);
  }
  const summary = await runConnector(c.req.param("id"), c.env, body.tenant_id);
  return summary ? c.json(summary) : c.json({ detail: `no connector '${c.req.param("id")}'` }, 404);
});

// ---- Live-telemetry correlation + IOC enrichment ----

app.post("/correlate/entra-signin", async (c) => {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body.employee_email !== "string" || !body.employee_email) {
    return c.json({ detail: "employee_email is required" }, 400);
  }
  const sinceIso = typeof body.since === "string" ? body.since : new Date(Date.now() - 7 * 24 * 3_600_000).toISOString();
  try {
    const result = await correlateLeakedCredential(c.env, body.employee_email, sinceIso);
    return c.json(result);
  } catch (error) {
    return c.json({ detail: error instanceof Error ? error.message : String(error) }, 502);
  }
});

app.get("/enrich/cve/:id", async (c) => {
  try {
    const enrichment = await enrichCve(c.req.param("id"), c.env);
    return c.json(enrichment);
  } catch (error) {
    return c.json({ detail: error instanceof Error ? error.message : String(error) }, 502);
  }
});

export { app };

/** Cron-triggered entry point (see wrangler.toml [triggers]) -- runs every registered connector for
 * every tenant with at least one asset on file, fully automated, no manual invocation required. Each
 * tenant's connector runs are fired via waitUntil so one slow tenant doesn't block another. */
async function scheduled(_event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
  const assets = await listAssets(env.AUDIT_DB);
  const tenantIds = [...new Set(assets.map((a) => a.tenant_id))];
  for (const tenantId of tenantIds) {
    ctx.waitUntil(runAllConnectors(env, tenantId).then(() => undefined));
  }
}

export default { fetch: app.fetch, scheduled };
