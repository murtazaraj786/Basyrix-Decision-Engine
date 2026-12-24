import type { Env } from "./env";

export const ENGINES = ["governance", "ai_ops", "secops", "dataops", "finops"] as const;
export const TRIGGER_TYPES = ["webhook", "schedule", "log_event", "ticket", "manual"] as const;
export const NODE_TYPES = ["reason", "gate", "action", "audit", "loop", "condition"] as const;
export const LOOP_BODY_NODE_TYPES = ["reason", "action"] as const;
export const CONDITION_BODY_NODE_TYPES = ["reason", "action", "condition"] as const;
const DEFAULT_MAX_ITERATIONS = 100;

/** Current low-cost Workers AI default; keep wrangler.toml aligned with this fallback. */
export const DEFAULT_REASONER_MODEL = "@cf/ibm-granite/granite-4.0-h-micro";

export type Engine = (typeof ENGINES)[number];
export type TriggerType = (typeof TRIGGER_TYPES)[number];
export type NodeType = (typeof NODE_TYPES)[number];

export interface WorkflowNode {
  id: string;
  type: NodeType;
  depends_on: string[];
  // reason
  prompt?: string;
  inputs?: string[];
  output_schema?: Record<string, string>;
  rationale_required?: true;
  // gate
  policy_ref?: string;
  on_deny?: "halt" | "escalate";
  on_allow?: string;
  // action
  connector?: {
    mode: "native" | "adapter";
    target: string;
    operation: string;
    params?: Record<string, unknown>;
    credential_mode?: "thin_proxy";
  };
  requires_gate?: string;
  // audit
  log_fields?: string[];
  // loop
  over?: string;
  body?: string[];
  max_iterations?: number;
  // condition
  field?: string;
  operator?: PolicyCondition["operator"];
  value?: unknown;
  branches?: { true?: string[]; false?: string[] };
  // stage (any node type)
  stage?: string;
  [key: string]: unknown;
}

export interface WorkflowStage {
  id: string;
  name: string;
}

export interface WorkflowDocument {
  workflow: {
    id: string;
    name: string;
    engine_origin: Engine;
    version: string;
    trigger: { type: TriggerType; source?: string; filter?: Record<string, unknown> };
    nodes: WorkflowNode[];
    stages?: WorkflowStage[];
  };
}

export interface CompiledWorkflow {
  id: string;
  name: string;
  engine_origin: Engine;
  version: string;
  trigger: WorkflowDocument["workflow"]["trigger"];
  nodes: WorkflowNode[];
  stages?: WorkflowStage[];
}

export interface PolicyCondition {
  field: string;
  operator: "equals" | "in" | "gte" | "lte" | "contains";
  value: unknown;
}

export interface Policy {
  id: string;
  version: string;
  description: string;
  applies_to: Engine[];
  severity: "critical" | "high" | "medium" | "low";
  conditions: PolicyCondition[];
  effect: "allow" | "deny";
  escalation?: { channel: string; sla_minutes: number };
  owner: string;
  review_cycle: string;
}

export interface PolicyDecision {
  result: "allow" | "deny";
  fail_closed: boolean;
  reason: string;
  policy_id: string;
  policy_version: string | null;
  severity?: Policy["severity"];
  escalation?: Policy["escalation"] | null;
  conditions: Array<{
    field: string;
    operator: PolicyCondition["operator"];
    expected: unknown;
    actual: unknown;
    met?: boolean;
    error?: string;
  }>;
}

export interface Control {
  id: string;
  framework: string;
  title: string;
  description: string;
  mapped_policies: string[];
  evidence_source: { node_type: NodeType; log_fields: string[] };
  evaluation: "continuous";
  drift_detection: {
    evaluation_window_minutes: number;
    on_drift: { channel: string; severity: string };
  };
}

export interface ControlStatus extends Control {
  status: "compliant" | "drift" | "gap";
  last_evidence_at: string | null;
  drift_alert?: Control["drift_detection"]["on_drift"];
}

export interface AuditRecord {
  audit_id: string;
  tenant_id: string;
  timestamp: string;
  workflow_id: string | null;
  policy_id: string | null;
  policy_version: string | null;
  result: string;
  log_fields: Record<string, unknown>;
}

export interface ReasonerConfig {
  policy_ref?: string;
  provider?: "workers_ai" | "self_hosted" | "azure_foundry";
  model?: string;
  system_prompt?: string;
  max_tokens?: number;
}

export interface ReasonOutput {
  decision: string;
  confidence: number;
  rationale: string;
  reasoner?: { policy_ref: string | null; provider?: string; model?: string; mode: "live" | "mock" };
}

export interface RunResult {
  workflow_id: string;
  engine_origin: Engine;
  halted: boolean;
  nodes: Record<string, unknown>;
}

export class CompileError extends Error {
  errors: string[];
  constructor(errors: string[]) {
    super(errors.join("; "));
    this.errors = errors;
  }
}

export class RunError extends Error {}
export class ReasonerError extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function ancestors(nodeId: string, deps: Map<string, string[]>): Set<string> {
  const seen = new Set<string>();
  const stack = [...(deps.get(nodeId) ?? [])];
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (seen.has(current)) continue;
    seen.add(current);
    stack.push(...(deps.get(current) ?? []));
  }
  return seen;
}

function hasCycle(deps: Map<string, string[]>): boolean {
  const color = new Map<string, number>();
  const visit = (node: string): boolean => {
    color.set(node, 1);
    for (const dep of deps.get(node) ?? []) {
      const c = color.get(dep) ?? 0;
      if (c === 1) return true;
      if (c === 0 && visit(dep)) return true;
    }
    color.set(node, 2);
    return false;
  };
  for (const node of deps.keys()) {
    if ((color.get(node) ?? 0) === 0 && visit(node)) return true;
  }
  return false;
}

/**
 * Compiles a raw workflow document into a CompiledWorkflow, enforcing the
 * Decision Engine's structural invariants at parse time (not left to the author):
 * every action requires a gate in its dependency chain, every path terminates
 * in an audit node, no cycles, no configurable rationale_required.
 */
export function compileWorkflow(document: unknown): CompiledWorkflow {
  const errors: string[] = [];
  if (!isRecord(document) || !isRecord(document.workflow)) {
    throw new CompileError(["document must have a top-level 'workflow' object"]);
  }
  const wf = document.workflow as Record<string, unknown>;

  for (const field of ["id", "name", "version"]) {
    if (typeof wf[field] !== "string" || !wf[field]) {
      errors.push(`workflow.${field}: required string`);
    }
  }
  if (!ENGINES.includes(wf.engine_origin as Engine)) {
    errors.push(`workflow.engine_origin: must be one of ${ENGINES.join("|")}`);
  }
  if (!isRecord(wf.trigger) || !TRIGGER_TYPES.includes((wf.trigger as any).type)) {
    errors.push(`workflow.trigger: required, with type one of ${TRIGGER_TYPES.join("|")}`);
  }
  if (!Array.isArray(wf.nodes) || wf.nodes.length === 0) {
    throw new CompileError([...errors, "workflow.nodes: required non-empty list"]);
  }

  const nodes: WorkflowNode[] = [];
  for (const raw of wf.nodes as unknown[]) {
    if (!isRecord(raw) || typeof raw.id !== "string") {
      errors.push("every node needs a string id");
      continue;
    }
    const type = raw.type as NodeType;
    if (!NODE_TYPES.includes(type)) {
      errors.push(`node '${raw.id}': unknown type '${type}'`);
      continue;
    }
    const depends_on = Array.isArray(raw.depends_on) ? (raw.depends_on as string[]) : [];

    if (type === "reason") {
      if (raw.rationale_required !== undefined && raw.rationale_required !== true) {
        errors.push(
          `node '${raw.id}': rationale_required is always true and not configurable (enforcement rule 2: no silent LLM decisions)`
        );
      }
      if (typeof raw.prompt !== "string") errors.push(`reason '${raw.id}': prompt required`);
    }
    if (type === "gate" && typeof raw.policy_ref !== "string") {
      errors.push(`gate '${raw.id}': policy_ref required`);
    }
    if (type === "action") {
      const connector = raw.connector;
      if (!isRecord(connector) || typeof connector.target !== "string") {
        errors.push(`action '${raw.id}': connector with target required`);
      } else if (connector.credential_mode !== undefined && connector.credential_mode !== "thin_proxy") {
        errors.push(`action '${raw.id}': credential_mode is fixed to thin_proxy`);
      }
    }
    if (type === "loop") {
      if (typeof raw.over !== "string" || !raw.over) {
        errors.push(`loop '${raw.id}': over is required (a context field path resolving to an array)`);
      }
      if (!Array.isArray(raw.body) || raw.body.length === 0) {
        errors.push(`loop '${raw.id}': body is required and must be a non-empty list of node ids`);
      }
    }
    if (type === "condition") {
      if (typeof raw.field !== "string" || !raw.field) {
        errors.push(`condition '${raw.id}': field is required (a context field path to evaluate)`);
      }
      if (typeof raw.operator !== "string" || !raw.operator) {
        errors.push(`condition '${raw.id}': operator is required`);
      }
      const branches = isRecord(raw.branches) ? raw.branches : {};
      const trueBranch = Array.isArray(branches.true) ? branches.true : [];
      const falseBranch = Array.isArray(branches.false) ? branches.false : [];
      if (trueBranch.length === 0 && falseBranch.length === 0) {
        errors.push(`condition '${raw.id}': branches.true and branches.false cannot both be empty`);
      }
    }

    const normalized: WorkflowNode = { ...(raw as object), depends_on } as WorkflowNode;
    if (type === "gate") normalized.on_deny = (raw.on_deny as any) ?? "halt";
    if (type === "action" && isRecord(raw.connector)) {
      normalized.connector = { credential_mode: "thin_proxy", ...(raw.connector as any) };
    }
    if (type === "audit") normalized.log_fields = (raw.log_fields as string[]) ?? [];
    if (type === "loop") normalized.max_iterations = (raw.max_iterations as number) ?? DEFAULT_MAX_ITERATIONS;
    if (type === "condition") {
      const branches = isRecord(raw.branches) ? raw.branches : {};
      normalized.branches = {
        true: Array.isArray(branches.true) ? (branches.true as string[]) : [],
        false: Array.isArray(branches.false) ? (branches.false as string[]) : [],
      };
    }
    nodes.push(normalized);
  }

  const byId = new Map(nodes.map((n) => [n.id, n]));
  if (byId.size !== nodes.length) errors.push("duplicate node ids");

  const loopBodyIds = new Set<string>();
  for (const node of nodes) {
    if (node.type !== "loop" || !Array.isArray(node.body)) continue;
    for (const bodyId of node.body) {
      const bodyNode = byId.get(bodyId);
      if (!bodyNode) {
        errors.push(`loop '${node.id}': body references unknown node '${bodyId}'`);
      } else if (!LOOP_BODY_NODE_TYPES.includes(bodyNode.type as any)) {
        errors.push(`loop '${node.id}': body node '${bodyId}' has type '${bodyNode.type}' — loop body nodes must be type reason or action`);
      }
      loopBodyIds.add(bodyId);
    }
  }

  const conditionBodyIds = new Set<string>();
  for (const node of nodes) {
    if (node.type !== "condition") continue;
    for (const branchName of ["true", "false"] as const) {
      for (const bodyId of node.branches?.[branchName] ?? []) {
        const bodyNode = byId.get(bodyId);
        if (!bodyNode) {
          errors.push(`condition '${node.id}': branches.${branchName} references unknown node '${bodyId}'`);
        } else if (!CONDITION_BODY_NODE_TYPES.includes(bodyNode.type as any)) {
          errors.push(
            `condition '${node.id}': branch node '${bodyId}' has type '${bodyNode.type}' — condition branch nodes must be type reason, action, or condition`
          );
        }
        conditionBodyIds.add(bodyId);
      }
    }
  }
  const bodyIds = new Set<string>([...loopBodyIds, ...conditionBodyIds]);

  const deps = new Map<string, string[]>();
  for (const node of nodes) {
    const valid: string[] = [];
    for (const dep of node.depends_on) {
      if (!byId.has(dep)) errors.push(`node '${node.id}' depends on unknown node '${dep}'`);
      else valid.push(dep);
    }
    deps.set(node.id, valid);
  }
  if (hasCycle(deps)) {
    throw new CompileError([...errors, "dependency cycle detected"]);
  }

  for (const node of nodes) {
    if (node.type !== "action") continue;
    if (!node.requires_gate) {
      errors.push(`action '${node.id}' has no requires_gate — a workflow that skips the gate fails to compile`);
      continue;
    }
    const gate = byId.get(node.requires_gate);
    if (!gate || gate.type !== "gate") {
      errors.push(`action '${node.id}': requires_gate '${node.requires_gate}' is not a gate node`);
    } else if (!ancestors(node.id, deps).has(node.requires_gate)) {
      errors.push(`action '${node.id}': gate '${node.requires_gate}' is not in its dependency chain`);
    }
  }

  const dependedOn = new Set(nodes.flatMap((n) => n.depends_on));
  if (!nodes.some((n) => n.type === "audit")) {
    errors.push("workflow has no audit node — every run must write to lineage");
  }
  for (const node of nodes) {
    if (bodyIds.has(node.id)) continue; // internal to a loop iteration or condition branch, not an independent path terminal
    if (!dependedOn.has(node.id) && node.type !== "audit") {
      errors.push(`terminal node '${node.id}' is type '${node.type}' — audit is required as the terminal node on every path`);
    }
  }

  const stages = Array.isArray(wf.stages) ? (wf.stages as WorkflowStage[]) : undefined;
  if (stages) {
    const stageOrder = new Map(stages.map((s, i) => [s.id, i]));
    for (const node of nodes) {
      if (node.stage === undefined) continue;
      if (!stageOrder.has(node.stage)) {
        errors.push(`node '${node.id}': stage '${node.stage}' is not declared in workflow.stages`);
        continue;
      }
      const nodeStageIndex = stageOrder.get(node.stage)!;
      for (const dep of node.depends_on) {
        const depNode = byId.get(dep);
        if (!depNode || depNode.stage === undefined || !stageOrder.has(depNode.stage)) continue;
        const depStageIndex = stageOrder.get(depNode.stage)!;
        if (depStageIndex > nodeStageIndex) {
          errors.push(
            `node '${node.id}' (stage '${node.stage}') depends on '${dep}' which is in a later stage ('${depNode.stage}') — stages must execute in declared order`
          );
        }
      }
    }
  }

  if (errors.length > 0) throw new CompileError(errors);
  return { ...wf, nodes, ...(stages ? { stages } : {}) } as CompiledWorkflow;
}

function resolveField(field: string, context: Record<string, unknown>): { resolved: boolean; value: unknown } {
  if (field in context) return { resolved: true, value: context[field] };
  let value: unknown = context;
  for (const part of field.split(".")) {
    if (!isRecord(value) || !(part in value)) return { resolved: false, value: undefined };
    value = value[part];
  }
  return { resolved: true, value };
}

function check(condition: PolicyCondition, value: unknown): boolean {
  switch (condition.operator) {
    case "equals":
      return value === condition.value;
    case "in":
      return Array.isArray(condition.value) && condition.value.includes(value);
    case "gte":
      if (typeof value !== "number" || typeof condition.value !== "number") throw new TypeError();
      return value >= condition.value;
    case "lte":
      if (typeof value !== "number" || typeof condition.value !== "number") throw new TypeError();
      return value <= condition.value;
    case "contains":
      if (typeof value === "string") return value.includes(String(condition.value));
      if (Array.isArray(value)) return value.includes(condition.value);
      throw new TypeError();
  }
}

/** Fail-closed policy evaluation: an unresolved condition or a missing policy_ref denies, it never silently passes. */
export function evaluatePolicy(
  policies: Record<string, Policy>,
  policyRef: string,
  context: Record<string, unknown>
): PolicyDecision {
  const policy = policies[policyRef];
  if (!policy) {
    return {
      result: "deny",
      fail_closed: true,
      reason: `policy_ref '${policyRef}' does not resolve to a policy`,
      policy_id: policyRef,
      policy_version: null,
      conditions: [],
    };
  }

  const trace: PolicyDecision["conditions"] = [];
  let allMet = true;
  let unresolvable = false;

  for (const condition of policy.conditions) {
    const { resolved, value } = resolveField(condition.field, context);
    const entry: PolicyDecision["conditions"][number] = {
      field: condition.field,
      operator: condition.operator,
      expected: condition.value,
      actual: resolved ? value : null,
    };
    if (!resolved) {
      entry.met = false;
      entry.error = "field not present in context";
      unresolvable = true;
    } else {
      try {
        entry.met = check(condition, value);
      } catch {
        entry.met = false;
        entry.error = "value not comparable with condition";
        unresolvable = true;
      }
    }
    allMet = allMet && entry.met === true;
    trace.push(entry);
  }

  const [result, reason] = unresolvable
    ? ["deny" as const, "one or more conditions unresolvable — fail-closed"]
    : allMet
      ? [policy.effect, "all conditions met"]
      : ["deny" as const, "conditions not met"];

  return {
    result,
    fail_closed: unresolvable,
    reason,
    policy_id: policy.id,
    policy_version: policy.version,
    severity: policy.severity,
    escalation: policy.escalation ?? null,
    conditions: trace,
  };
}

const AUDIT_SCHEMA = `CREATE TABLE IF NOT EXISTS audit (
  audit_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', ts TEXT NOT NULL, workflow_id TEXT,
  policy_id TEXT, policy_version TEXT, result TEXT NOT NULL, log_fields TEXT NOT NULL)`;

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await db.prepare(AUDIT_SCHEMA).run();
  try {
    await db.prepare("ALTER TABLE audit ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'").run();
  } catch {
    // Existing D1 tables may already have the column; SQLite has no ADD COLUMN IF NOT EXISTS.
  }
  schemaReady = true;
}

export async function writeAudit(
  db: D1Database,
  record: Omit<AuditRecord, "audit_id" | "tenant_id" | "timestamp">,
  tenantId = "system"
): Promise<AuditRecord> {
  await ensureSchema(db);
  const full: AuditRecord = {
    audit_id: crypto.randomUUID(),
    tenant_id: tenantId,
    timestamp: new Date().toISOString(),
    ...record,
  };
  await db
    .prepare(
      "INSERT INTO audit (audit_id, tenant_id, ts, workflow_id, policy_id, policy_version, result, log_fields) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(
      full.audit_id,
      full.tenant_id,
      full.timestamp,
      full.workflow_id,
      full.policy_id,
      full.policy_version,
      full.result,
      JSON.stringify(full.log_fields)
    )
    .run();
  return full;
}

/**
 * Newest audit row per policy, with its result.
 *
 * controlStatus() deliberately looks only at *when* evidence last arrived, because for an
 * incident-response control the arrival of a gate decision is itself the evidence. Baseline
 * posture needs the other half too: a policy evaluated 10 minutes ago and denied is a live
 * violation, not a compliant control, and reporting it as fresh-therefore-fine would be worse
 * than saying nothing. One query for the whole set rather than one per policy — the posture
 * view asks about every baseline policy at once.
 */
export async function latestDecisions(
  db: D1Database,
  policyIds: string[],
  tenantId: string | null = null
): Promise<Map<string, { result: string; timestamp: string }>> {
  await ensureSchema(db);
  const latest = new Map<string, { result: string; timestamp: string }>();
  if (policyIds.length === 0) return latest;

  const placeholders = policyIds.map(() => "?").join(", ");
  const tenantClause = tenantId === null ? "" : " AND tenant_id = ?";
  const binds = tenantId === null ? policyIds : [...policyIds, tenantId];
  const { results } = await db
    .prepare(`SELECT policy_id, result, ts FROM audit WHERE policy_id IN (${placeholders})${tenantClause} ORDER BY ts ASC`)
    .bind(...binds)
    .all<{ policy_id: string; result: string; ts: string }>();

  // Ascending order means the last write for a policy wins, which is the newest.
  for (const row of results) latest.set(row.policy_id, { result: row.result, timestamp: row.ts });
  return latest;
}

export async function listAudit(
  db: D1Database,
  filters: { workflow_id?: string; policy_id?: string; tenant_id?: string | null }
): Promise<AuditRecord[]> {
  await ensureSchema(db);
  const clauses: string[] = [];
  const binds: string[] = [];
  if (filters.workflow_id) {
    clauses.push("workflow_id = ?");
    binds.push(filters.workflow_id);
  }
  if (filters.policy_id) {
    clauses.push("policy_id = ?");
    binds.push(filters.policy_id);
  }
  if (filters.tenant_id !== undefined && filters.tenant_id !== null) {
    clauses.push("tenant_id = ?");
    binds.push(filters.tenant_id);
  }
  const where = clauses.length > 0 ? ` WHERE ${clauses.join(" AND ")}` : "";
  const { results } = await db
    .prepare(`SELECT * FROM audit${where} ORDER BY ts ASC LIMIT 1000`)
    .bind(...binds)
    .all<Record<string, string>>();
  return results.map((row) => ({
    audit_id: row.audit_id,
    tenant_id: row.tenant_id ?? "system",
    timestamp: row.ts,
    workflow_id: row.workflow_id,
    policy_id: row.policy_id,
    policy_version: row.policy_version,
    result: row.result,
    log_fields: JSON.parse(row.log_fields),
  }));
}

/**
 * A control is "compliant" only if every mapped policy has fresh audit evidence within
 * its window; a policy that never fired is a "gap", and stale evidence is "drift" —
 * silence is treated as unproven, never as passing.
 */
export async function controlStatus(db: D1Database, control: Control, now = new Date(), tenantId: string | null = null): Promise<ControlStatus> {
  await ensureSchema(db);
  const windowMs = control.drift_detection.evaluation_window_minutes * 60_000;
  const statuses: Array<"compliant" | "drift" | "gap"> = [];
  let lastEvidence: string | null = null;

  for (const policyId of control.mapped_policies) {
    const row = tenantId === null
      ? await db.prepare("SELECT MAX(ts) AS newest FROM audit WHERE policy_id = ?").bind(policyId).first<{ newest: string | null }>()
      : await db.prepare("SELECT MAX(ts) AS newest FROM audit WHERE policy_id = ? AND tenant_id = ?").bind(policyId, tenantId).first<{ newest: string | null }>();
    if (!row?.newest) {
      statuses.push("gap");
      continue;
    }
    if (!lastEvidence || row.newest > lastEvidence) lastEvidence = row.newest;
    statuses.push(now.getTime() - Date.parse(row.newest) <= windowMs ? "compliant" : "drift");
  }

  const status = statuses.includes("gap") ? "gap" : statuses.includes("drift") ? "drift" : "compliant";
  const result: ControlStatus = { ...control, status, last_evidence_at: lastEvidence };
  if (status === "drift") result.drift_alert = control.drift_detection.on_drift;
  return result;
}

function extractJson(text: string): unknown {
  let candidate = text.trim();
  const fenced = candidate.match(/```(?:json)?\s*(\{[\s\S]*?\})\s*```/);
  if (fenced) candidate = fenced[1];
  else if (!candidate.startsWith("{")) {
    const brace = candidate.match(/\{[\s\S]*\}/);
    if (brace) candidate = brace[0];
  }
  return JSON.parse(candidate);
}

function validateReasonOutput(raw: unknown, nodeId: string): ReasonOutput {
  if (
    !isRecord(raw) ||
    typeof raw.decision !== "string" ||
    typeof raw.confidence !== "number" ||
    raw.confidence < 0 ||
    raw.confidence > 1 ||
    typeof raw.rationale !== "string" ||
    raw.rationale.length === 0
  ) {
    throw new ReasonerError(
      `reasoner for '${nodeId}' returned output that does not validate as a decision with rationale — no silent LLM decisions, fail-closed`
    );
  }
  return { decision: raw.decision, confidence: raw.confidence, rationale: raw.rationale };
}

function downstreamGate(workflow: CompiledWorkflow, node: WorkflowNode): WorkflowNode | null {
  const byId = new Map(workflow.nodes.map((n) => [n.id, n]));
  const gates = workflow.nodes.filter((n) => n.type === "gate");
  for (const gate of gates) {
    const stack = [...gate.depends_on];
    const seen = new Set<string>();
    while (stack.length > 0) {
      const current = stack.pop()!;
      if (seen.has(current)) continue;
      seen.add(current);
      if (current === node.id) return gate;
      stack.push(...(byId.get(current)?.depends_on ?? []));
    }
  }
  return gates[0] ?? null;
}

function resolveReasoner(
  reasoners: Record<string, ReasonerConfig>,
  env: Env,
  policyRef: string,
  defaultSystemPrompt: string
): Required<Pick<ReasonerConfig, "provider" | "model" | "system_prompt" | "max_tokens">> & { policy_ref: string } {
  const config = reasoners[policyRef];
  return {
    policy_ref: policyRef,
    provider: config?.provider ?? (env.BASYRIX_LLM_PROVIDER as any) ?? "workers_ai",
    model: config?.model ?? env.BASYRIX_LLM_MODEL ?? DEFAULT_REASONER_MODEL,
    system_prompt: config?.system_prompt ?? defaultSystemPrompt,
    max_tokens: config?.max_tokens ?? 2048,
  };
}

function providerConfigured(env: Env, provider: string): boolean {
  if (provider === "workers_ai") return env.AI !== undefined;
  if (provider === "self_hosted") return Boolean(env.BASYRIX_LLM_BASE_URL);
  if (provider === "azure_foundry") return Boolean(env.AZURE_FOUNDRY_ENDPOINT && env.AZURE_FOUNDRY_API_KEY);
  return false;
}

function reasonerPrompt(node: WorkflowNode, triggerEvent: Record<string, unknown>): string {
  return `## Decision to make
${node.prompt}

## Expected output schema
${JSON.stringify(node.output_schema ?? {}, null, 2)}

## Trigger event
${JSON.stringify(triggerEvent, Object.keys(triggerEvent).sort(), 2)}

Assess the event. Respond with ONLY a JSON object of the shape {"decision": "<one option from the output schema>", "confidence": <float 0.0-1.0>, "rationale": "<concise evidence-based justification>"} and nothing else — no prose, no code fences.`;
}

/** Deterministic reasoner used when no live LLM provider is configured — lets workflows run in dev/CI without credentials. */
function mockReason(node: WorkflowNode, triggerEvent: Record<string, unknown>): ReasonOutput {
  const overrides = isRecord((triggerEvent as any)._mock) ? (triggerEvent as any)._mock : {};
  const override = isRecord(overrides[node.id]) ? overrides[node.id] : {};
  const options = String((node.output_schema ?? {}).decision ?? "unknown").split("|");
  const decision = typeof override.decision === "string" ? override.decision : options[0];
  return {
    decision,
    confidence: typeof override.confidence === "number" ? override.confidence : 0.9,
    rationale:
      typeof override.rationale === "string"
        ? override.rationale
        : `[mock reasoner] deterministic assessment of ${node.id}: decision '${decision}'`,
  };
}

// Azure Foundry's versioned Model Inference API is deprecated. Keep an explicit
// legacy pin available, but use the supported OpenAI v1 chat contract by default.
function azureChatRequest(
  endpoint: string,
  key: string,
  apiVersion: string | undefined,
  model: string,
  maxTokens: number,
): { url: string; headers: Record<string, string>; tokenLimit: Record<string, number> } {
  if (!model.trim() || model.trim().startsWith("@cf/")) {
    throw new ReasonerError("azure_foundry requires an Azure model deployment name");
  }
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new ReasonerError("azure_foundry requires a valid HTTPS endpoint");
  }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new ReasonerError("azure_foundry requires HTTPS without URL credentials, query or fragment");
  }
  const path = url.pathname.replace(/\/+$/, "");
  const version = apiVersion?.trim() || "v1";
  if (version === "v1") {
    const knownAzureHost = /^[a-z0-9][a-z0-9-]*\.(?:services\.ai|openai)\.azure\.com$/i.test(url.hostname);
    if (path === "/openai/v1" || path === "/openai/v1/chat/completions" ||
        (knownAzureHost && ["", "/models", "/models/chat/completions"].includes(path))) {
      url.pathname = "/openai/v1/chat/completions";
    } else {
      throw new ReasonerError("azure_foundry needs an explicit /openai/v1 endpoint or an explicit legacy API version");
    }
    return { url: url.toString(), headers: { Authorization: `Bearer ${key}` }, tokenLimit: { max_completion_tokens: maxTokens } };
  }
  if (!/^\d{4}-\d{2}-\d{2}(?:-preview)?$/.test(version) || path.includes("/openai/")) {
    throw new ReasonerError("azure_foundry legacy API version or endpoint is invalid");
  }
  url.pathname = path.endsWith("/models/chat/completions") ? path
    : path.endsWith("/models") ? `${path}/chat/completions`
    : `${path}/models/chat/completions`;
  url.searchParams.set("api-version", version);
  return { url: url.toString(), headers: { "api-key": key }, tokenLimit: { max_tokens: maxTokens } };
}

async function chatCompletions(
  url: string,
  headers: Record<string, string>,
  body: Record<string, unknown>,
  label: string,
  allowRedirect = true,
): Promise<string> {
  let response = await fetch(url, {
    method: "POST",
    redirect: allowRedirect ? "follow" : "error",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  if (response.status === 400 && (await response.clone().text()).includes("response_format")) {
    const { response_format: _omit, ...rest } = body;
    response = await fetch(url, {
      method: "POST",
      redirect: allowRedirect ? "follow" : "error",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(rest),
    });
  }
  if (!response.ok) {
    throw new ReasonerError(`${label} failed: HTTP ${response.status} ${(await response.text()).slice(0, 200)}`);
  }
  const payload = await response.json<any>();
  const content = payload.choices?.[0]?.message?.content;
  if (typeof content !== "string") {
    throw new ReasonerError(`${label} returned an unexpected response shape`);
  }
  return content;
}

async function liveReason(
  env: Env,
  config: ReturnType<typeof resolveReasoner>,
  node: WorkflowNode,
  triggerEvent: Record<string, unknown>
): Promise<ReasonOutput> {
  const prompt = reasonerPrompt(node, triggerEvent);
  let text: string;

  if (config.provider === "workers_ai") {
    let result: unknown;
    try {
      result = await env.AI!.run(config.model as any, {
        messages: [
          { role: "system", content: config.system_prompt },
          { role: "user", content: prompt },
        ],
        max_tokens: config.max_tokens,
        temperature: 0,
      } as any);
    } catch (error) {
      throw new ReasonerError(`workers_ai call to ${config.model} failed: ${error}`);
    }
    // Cloudflare's `ai.run` can return either the legacy response field or the
    // OpenAI chat-completions envelope. Preserve structured legacy responses and
    // reject malformed/empty outputs rather than inventing reasoning.
    const response = isRecord(result) ? result.response : undefined;
    const choices = isRecord(result) ? result.choices : undefined;
    const first = Array.isArray(choices) && isRecord(choices[0]) ? choices[0] : undefined;
    const message = first && isRecord(first.message) ? first.message : undefined;
    if (typeof response === "string" && response.trim()) text = response;
    else if (isRecord(response)) text = JSON.stringify(response);
    else if (message && typeof message.content === "string" && message.content.trim()) text = message.content;
    else throw new ReasonerError(`workers_ai returned no text from ${config.model}`);
  } else if (config.provider === "self_hosted") {
    if (!env.BASYRIX_LLM_BASE_URL) throw new ReasonerError("self_hosted provider needs BASYRIX_LLM_BASE_URL");
    const headers: Record<string, string> = {};
    if (env.BASYRIX_LLM_API_KEY) headers.Authorization = `Bearer ${env.BASYRIX_LLM_API_KEY}`;
    text = await chatCompletions(
      `${env.BASYRIX_LLM_BASE_URL.replace(/\/$/, "")}/chat/completions`,
      headers,
      {
        model: config.model,
        max_tokens: config.max_tokens,
        temperature: 0,
        messages: [
          { role: "system", content: config.system_prompt },
          { role: "user", content: prompt },
        ],
        response_format: { type: "json_object" },
      },
      `self_hosted call to ${config.model}`
    );
  } else if (config.provider === "azure_foundry") {
    if (!env.AZURE_FOUNDRY_ENDPOINT || !env.AZURE_FOUNDRY_API_KEY) {
      throw new ReasonerError("azure_foundry provider needs AZURE_FOUNDRY_ENDPOINT and AZURE_FOUNDRY_API_KEY");
    }
    const request = azureChatRequest(env.AZURE_FOUNDRY_ENDPOINT, env.AZURE_FOUNDRY_API_KEY,
      env.AZURE_FOUNDRY_API_VERSION, config.model, config.max_tokens);
    text = await chatCompletions(
      request.url,
      request.headers,
      {
        model: config.model,
        ...request.tokenLimit,
        temperature: 0,
        messages: [
          { role: "system", content: config.system_prompt },
          { role: "user", content: prompt },
        ],
        response_format: { type: "json_object" },
      },
      `azure_foundry call to ${config.model}`,
      false
    );
  } else {
    throw new ReasonerError(`unknown LLM provider '${config.provider}'`);
  }

  let parsed: unknown;
  try {
    parsed = extractJson(text);
  } catch {
    throw new ReasonerError(`reasoner for '${node.id}' returned unparseable output — no silent LLM decisions, fail-closed`);
  }
  return validateReasonOutput(parsed, node.id);
}

async function reason(
  env: Env,
  reasoners: Record<string, ReasonerConfig>,
  defaultSystemPrompt: string,
  workflow: CompiledWorkflow,
  node: WorkflowNode,
  triggerEvent: Record<string, unknown>
): Promise<ReasonOutput> {
  const gate = downstreamGate(workflow, node);
  const config = resolveReasoner(reasoners, env, gate?.policy_ref ?? "", defaultSystemPrompt);
  const requested = env.BASYRIX_REASONER_MODE ?? "auto";
  const mode: "live" | "mock" = requested === "auto" ? (providerConfigured(env, config.provider) ? "live" : "mock") : requested;
  const output = mode === "mock" ? mockReason(node, triggerEvent) : await liveReason(env, config, node, triggerEvent);
  output.reasoner = { policy_ref: config.policy_ref || null, provider: config.provider, model: config.model, mode };
  return output;
}

function topologicalOrder(workflow: CompiledWorkflow): WorkflowNode[] {
  const byId = new Map(workflow.nodes.map((n) => [n.id, n]));
  const indegree = new Map(workflow.nodes.map((n) => [n.id, n.depends_on.length]));
  const dependents = new Map<string, string[]>();
  for (const node of workflow.nodes) {
    for (const dep of node.depends_on) {
      dependents.set(dep, [...(dependents.get(dep) ?? []), node.id]);
    }
  }
  const queue = workflow.nodes.filter((n) => n.depends_on.length === 0).map((n) => n.id);
  const order: WorkflowNode[] = [];
  while (queue.length > 0) {
    const id = queue.shift()!;
    order.push(byId.get(id)!);
    for (const dependent of dependents.get(id) ?? []) {
      const remaining = indegree.get(dependent)! - 1;
      indegree.set(dependent, remaining);
      if (remaining === 0) queue.push(dependent);
    }
  }
  return order;
}

/**
 * Executes a compiled workflow node by node in topological order. Reason nodes
 * produce a rationale-bearing decision (or replay a supplied reasonOutputs override
 * for testing); gate nodes evaluate policy and halt the run on deny/escalate; action
 * nodes only dispatch when their requires_gate resolved to "allow"; audit nodes write
 * the run's evidence to D1 — the only place gate outcomes become audit-trail fact.
 */
/** Executes a single reason/action node against the given context; shared between the top-level run and loop-body iterations. */
async function executeBodyNode(
  env: Env,
  reasoners: Record<string, ReasonerConfig>,
  defaultSystemPrompt: string,
  workflow: CompiledWorkflow,
  node: WorkflowNode,
  triggerEvent: Record<string, unknown>,
  context: Record<string, unknown>,
  gateResults: Record<string, string>,
  reasonOutputs: Record<string, ReasonOutput>
): Promise<unknown> {
  if (node.type === "reason") {
    let output = reasonOutputs[node.id];
    if (output === undefined) {
      try {
        output = await reason(env, reasoners, defaultSystemPrompt, workflow, node, triggerEvent);
      } catch (error) {
        if (error instanceof ReasonerError) throw new RunError(error.message);
        throw error;
      }
    }
    if (typeof output.rationale !== "string" || output.rationale.length === 0) {
      throw new RunError(`reason node '${node.id}' output has no rationale — no silent LLM decisions`);
    }
    context[node.id] = output;
    return { type: "reason", output };
  }
  // type === "action"
  const authorized = gateResults[node.requires_gate ?? ""] === "allow";
  const status = authorized ? "executed" : "not_authorized";
  const dispatch = authorized
    ? {
        mode: node.connector!.mode,
        target: node.connector!.target,
        operation: node.connector!.operation,
        ...(node.connector!.mode === "adapter" ? { credential_mode: node.connector!.credential_mode } : {}),
      }
    : null;
  context[node.id] = { status };
  return { type: "action", status, dispatch };
}

/** Marks a skipped branch's body node — and, recursively, any nested condition's own branch bodies — without executing it. */
function markSkippedBranch(id: string, byId: Map<string, WorkflowNode>, nodeResults: Record<string, unknown>): void {
  const node = byId.get(id);
  if (!node) return;
  nodeResults[id] = { type: node.type, status: "skipped_branch" };
  if (node.type === "condition") {
    for (const branchName of ["true", "false"] as const) {
      for (const nestedId of node.branches?.[branchName] ?? []) markSkippedBranch(nestedId, byId, nodeResults);
    }
  }
}

/**
 * Evaluates a condition node's field/operator/value against run context and executes only the
 * matched branch's body nodes (reason/action, or recursively another condition for nesting). An
 * unresolved field or a type-incompatible comparison fails closed to the false branch — the same
 * "don't act on an unproven condition" posture as gate, rather than halting the whole run.
 */
async function executeConditionNode(
  env: Env,
  reasoners: Record<string, ReasonerConfig>,
  defaultSystemPrompt: string,
  workflow: CompiledWorkflow,
  node: WorkflowNode,
  triggerEvent: Record<string, unknown>,
  context: Record<string, unknown>,
  gateResults: Record<string, string>,
  reasonOutputs: Record<string, ReasonOutput>,
  byId: Map<string, WorkflowNode>,
  nodeResults: Record<string, unknown>
): Promise<unknown> {
  const { resolved, value } = resolveField(node.field!, context);
  let met = false;
  let failClosed = false;
  if (!resolved) {
    failClosed = true;
  } else {
    try {
      met = check({ field: node.field!, operator: node.operator!, value: node.value }, value);
    } catch {
      failClosed = true;
    }
  }
  const branch: "true" | "false" = !failClosed && met ? "true" : "false";
  const otherBranch: "true" | "false" = branch === "true" ? "false" : "true";

  for (const id of node.branches?.[otherBranch] ?? []) markSkippedBranch(id, byId, nodeResults);

  const results: Record<string, unknown> = {};
  for (const id of node.branches?.[branch] ?? []) {
    const bodyNode = byId.get(id)!;
    const result =
      bodyNode.type === "condition"
        ? await executeConditionNode(
            env,
            reasoners,
            defaultSystemPrompt,
            workflow,
            bodyNode,
            triggerEvent,
            context,
            gateResults,
            reasonOutputs,
            byId,
            nodeResults
          )
        : await executeBodyNode(
            env,
            reasoners,
            defaultSystemPrompt,
            workflow,
            bodyNode,
            triggerEvent,
            context,
            gateResults,
            reasonOutputs
          );
    results[id] = result;
    nodeResults[id] = result;
  }

  const outcome = {
    type: "condition",
    field: node.field,
    operator: node.operator,
    expected: node.value,
    actual: resolved ? value : null,
    met,
    branch,
    fail_closed: failClosed,
    results,
  };
  context[node.id] = { branch, met, fail_closed: failClosed };
  return outcome;
}

export async function executeRun(
  env: Env,
  policies: Record<string, Policy>,
  reasoners: Record<string, ReasonerConfig>,
  defaultSystemPrompt: string,
  workflow: CompiledWorkflow,
  triggerEvent: Record<string, unknown>,
  reasonOutputs: Record<string, ReasonOutput>
): Promise<RunResult> {
  const context: Record<string, unknown> = { trigger: triggerEvent };
  const nodeResults: Record<string, unknown> = {};
  const gateResults: Record<string, string> = {};
  let halted = false;

  const byId = new Map(workflow.nodes.map((n) => [n.id, n]));
  const loopBodyIds = new Set<string>();
  const conditionBodyIds = new Set<string>();
  for (const n of workflow.nodes) {
    if (n.type === "loop") for (const id of n.body ?? []) loopBodyIds.add(id);
    if (n.type === "condition") {
      for (const branchName of ["true", "false"] as const) {
        for (const id of n.branches?.[branchName] ?? []) conditionBodyIds.add(id);
      }
    }
  }
  const bodyIds = new Set<string>([...loopBodyIds, ...conditionBodyIds]);

  for (const node of topologicalOrder(workflow)) {
    if (bodyIds.has(node.id)) continue; // executed inside its owning loop or condition node, not here
    if (node.type === "condition") {
      nodeResults[node.id] = await executeConditionNode(
        env,
        reasoners,
        defaultSystemPrompt,
        workflow,
        node,
        triggerEvent,
        context,
        gateResults,
        reasonOutputs,
        byId,
        nodeResults
      );
      continue;
    }
    if (node.type === "loop") {
      const { resolved, value } = resolveField(node.over!, context);
      if (!resolved || !Array.isArray(value)) {
        throw new RunError(`loop '${node.id}': 'over' field '${node.over}' did not resolve to an array — fail-closed`);
      }
      const maxIterations = node.max_iterations ?? DEFAULT_MAX_ITERATIONS;
      if (value.length > maxIterations) {
        throw new RunError(
          `loop '${node.id}': resolved array has ${value.length} items, exceeding max_iterations (${maxIterations}) — fail-closed`
        );
      }
      const bodyNodes = (node.body ?? []).map((id) => byId.get(id)!).filter(Boolean);
      const iterations: Array<{ index: number; item: unknown; results: Record<string, unknown> }> = [];
      for (let index = 0; index < value.length; index++) {
        const item = value[index];
        const iterContext: Record<string, unknown> = { ...context, item, index };
        const iterResults: Record<string, unknown> = {};
        for (const bodyNode of bodyNodes) {
          iterResults[bodyNode.id] = await executeBodyNode(
            env,
            reasoners,
            defaultSystemPrompt,
            workflow,
            bodyNode,
            triggerEvent,
            iterContext,
            gateResults,
            reasonOutputs
          );
        }
        iterations.push({ index, item, results: iterResults });
      }
      context[node.id] = { count: value.length, iterations };
      nodeResults[node.id] = { type: "loop", over: node.over, count: value.length, iterations };
      continue;
    }
    if (node.type === "reason") {
      let output = reasonOutputs[node.id];
      if (output === undefined) {
        try {
          output = await reason(env, reasoners, defaultSystemPrompt, workflow, node, triggerEvent);
        } catch (error) {
          if (error instanceof ReasonerError) throw new RunError(error.message);
          throw error;
        }
      }
      if (typeof output.rationale !== "string" || output.rationale.length === 0) {
        throw new RunError(`reason node '${node.id}' output has no rationale — no silent LLM decisions`);
      }
      context[node.id] = output;
      nodeResults[node.id] = { type: "reason", output };
    } else if (node.type === "gate") {
      if (halted) {
        nodeResults[node.id] = { type: "gate", status: "skipped" };
        continue;
      }
      const decision = evaluatePolicy(policies, node.policy_ref!, context);
      gateResults[node.id] = decision.result;
      context[node.id] = { result: decision.result };
      const outcome: Record<string, unknown> = { type: "gate", decision };
      if (decision.result !== "allow") {
        outcome.on_deny = node.on_deny;
        if (node.on_deny === "halt") halted = true;
        else if (node.on_deny === "escalate") {
          outcome.escalated_to = isRecord(decision.escalation) ? (decision.escalation as any).channel : null;
          halted = true;
        }
      }
      nodeResults[node.id] = outcome;
    } else if (node.type === "action") {
      const authorized = gateResults[node.requires_gate ?? ""] === "allow";
      const status = authorized ? "executed" : "not_authorized";
      const dispatch = authorized
        ? {
            mode: node.connector!.mode,
            target: node.connector!.target,
            operation: node.connector!.operation,
            ...(node.connector!.mode === "adapter" ? { credential_mode: node.connector!.credential_mode } : {}),
          }
        : null;
      context[node.id] = { status };
      nodeResults[node.id] = { type: "action", status, dispatch };
    } else {
      const logFields: Record<string, unknown> = {};
      for (const field of node.log_fields ?? []) {
        const { resolved, value } = resolveField(field, context);
        logFields[field] = resolved ? value : null;
      }
      const gateValues = Object.values(gateResults);
      const summary = gateValues.length > 0 && gateValues.every((r) => r === "allow") ? "allow" : "deny";
      const primaryGate = workflow.nodes.find((n) => n.type === "gate");
      const policy = primaryGate ? policies[primaryGate.policy_ref!] : undefined;
      const record = await writeAudit(env.AUDIT_DB, {
        workflow_id: workflow.id,
        policy_id: policy?.id ?? primaryGate?.policy_ref ?? null,
        policy_version: policy?.version ?? null,
        result: summary,
        log_fields: logFields,
      }, typeof triggerEvent.tenant_id === "string" ? triggerEvent.tenant_id : "system");
      nodeResults[node.id] = { type: "audit", audit_id: record.audit_id };
    }
  }

  return { workflow_id: workflow.id, engine_origin: workflow.engine_origin, halted, nodes: nodeResults };
}
