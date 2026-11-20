import type { CompiledWorkflow, RunResult } from "./engine";
import type { Env } from "./env";

/** Matches the WorkflowResult accepted by secops-portal's POST /ingest/torq/workflow-result (services/secops-portal/src/index.ts), with MVP1
 * tenant/correlation metadata added for the serverless Worker bridge and future investigation joins. */
export interface SocMonitorWorkflowResult {
  id: string;
  workflow_name: string;
  source_event_id: string | null;
  status: string;
  started_at: string;
  completed_at: string | null;
  decisions: Record<string, unknown>[];
  actions_taken: Record<string, unknown>[];
  errors: string[];
  ticket_id: string | null;
  dashboard_event_id: string | null;
  tenant_id?: string;
  correlation_id?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Flattens a secops-api RunResult into the WorkflowResult shape SecOps's dashboard already
 * knows how to render -- gate/reason nodes become `decisions`, action nodes become `actions_taken`,
 * an unauthorized action becomes an `errors` entry rather than being silently dropped. */
export function buildSocMonitorWorkflowResult(
  workflow: CompiledWorkflow,
  run: RunResult,
  startedAt: Date,
  completedAt: Date,
  sourceEventId: string | null = null,
  metadata: { tenant_id?: string; correlation_id?: string } = {}
): SocMonitorWorkflowResult {
  const decisions: Record<string, unknown>[] = [];
  const actionsTaken: Record<string, unknown>[] = [];
  const errors: string[] = [];

  for (const [nodeId, result] of Object.entries(run.nodes)) {
    if (!isRecord(result)) continue;
    if (result.type === "gate") {
      const decision = isRecord(result.decision) ? result.decision : {};
      decisions.push({
        node_id: nodeId,
        type: "gate",
        policy_id: decision.policy_id ?? null,
        result: decision.result ?? null,
        reason: decision.reason ?? null,
      });
      if (decision.result && decision.result !== "allow") {
        errors.push(`gate '${nodeId}' denied: ${decision.reason ?? "no reason given"}`);
      }
    } else if (result.type === "reason") {
      const output = isRecord(result.output) ? result.output : {};
      decisions.push({
        node_id: nodeId,
        type: "reason",
        decision: output.decision ?? null,
        confidence: output.confidence ?? null,
        rationale: output.rationale ?? null,
      });
    } else if (result.type === "action") {
      actionsTaken.push({ node_id: nodeId, status: result.status ?? null, dispatch: result.dispatch ?? null });
      if (result.status === "not_authorized") {
        errors.push(`action '${nodeId}' not authorized -- upstream gate did not allow`);
      }
    }
  }

  return {
    id: crypto.randomUUID(),
    workflow_name: workflow.name,
    source_event_id: sourceEventId,
    status: run.halted ? "halted" : "completed",
    started_at: startedAt.toISOString(),
    completed_at: completedAt.toISOString(),
    decisions,
    actions_taken: actionsTaken,
    errors,
    ticket_id: null,
    dashboard_event_id: null,
    ...metadata,
  };
}

/** Best-effort push to SecOps's dashboard. Never throws: an unreachable or unconfigured
 * dashboard must not fail or slow down a real workflow run -- this is telemetry, not the source of truth
 * (the D1 audit trail is). Call via `c.executionCtx.waitUntil(...)` so it doesn't add to run latency. */
export async function pushToSocMonitor(env: Env, payload: SocMonitorWorkflowResult): Promise<void> {
  if (!env.SOC_MONITOR && !env.SOC_MONITOR_INGEST_URL) return;

  const path = "/ingest/torq/workflow-result";
  const init: RequestInit = {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(env.SOC_MONITOR_INGEST_API_KEY ? { "x-api-key": env.SOC_MONITOR_INGEST_API_KEY } : {}),
    },
    body: JSON.stringify(payload),
  };

  try {
    const response = env.SOC_MONITOR
      ? await env.SOC_MONITOR.fetch(new Request(`https://secops-portal${path}`, init))
      : await fetch(`${env.SOC_MONITOR_INGEST_URL!.replace(/\/$/, "")}${path}`, init);

    if (!response.ok) {
      console.error("SecOps monitor bridge rejected telemetry", {
        status: response.status,
        workflow_result_id: payload.id,
      });
    }
  } catch (error) {
    console.error("SecOps monitor bridge failed", {
      message: error instanceof Error ? error.message : String(error),
      workflow_result_id: payload.id,
    });
  }
}
