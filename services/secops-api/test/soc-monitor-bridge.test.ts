import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildSocMonitorWorkflowResult, pushToSocMonitor } from "../src/soc-monitor-bridge";
import type { CompiledWorkflow, RunResult } from "../src/engine";
import type { Env } from "../src/env";

const WORKFLOW: CompiledWorkflow = {
  id: "wf-001",
  name: "Suspicious OIDC token reuse → isolate + notify",
  engine_origin: "secops",
  version: "0.1",
  trigger: { type: "log_event" },
  nodes: [],
};

function runResult(overrides: Partial<RunResult["nodes"]> = {}, halted = false): RunResult {
  return {
    workflow_id: "wf-001",
    engine_origin: "secops",
    halted,
    nodes: {
      triage: { type: "reason", output: { decision: "compromise", confidence: 0.92, rationale: "impossible travel" } },
      policy_check: { type: "gate", decision: { policy_id: "governance.identity.auto_isolate_v2", result: "allow", reason: "all conditions met" } },
      isolate_action: { type: "action", status: "executed", dispatch: { mode: "native", target: "sentinel", operation: "revoke_token" } },
      notify_action: { type: "action", status: "executed", dispatch: { mode: "adapter", target: "power_automate.security_notify_flow", operation: "trigger" } },
      log: { type: "audit", audit_id: "abc-123" },
      ...overrides,
    },
  };
}

describe("buildSocMonitorWorkflowResult", () => {
  it("maps reason/gate nodes to decisions and action nodes to actions_taken", () => {
    const started = new Date("2026-07-23T18:00:00Z");
    const completed = new Date("2026-07-23T18:00:05Z");
    const result = buildSocMonitorWorkflowResult(WORKFLOW, runResult(), started, completed);

    expect(result.workflow_name).toBe(WORKFLOW.name);
    expect(result.status).toBe("completed");
    expect(result.started_at).toBe(started.toISOString());
    expect(result.completed_at).toBe(completed.toISOString());
    expect(result.decisions).toEqual([
      { node_id: "triage", type: "reason", decision: "compromise", confidence: 0.92, rationale: "impossible travel" },
      { node_id: "policy_check", type: "gate", policy_id: "governance.identity.auto_isolate_v2", result: "allow", reason: "all conditions met" },
    ]);
    expect(result.actions_taken).toEqual([
      { node_id: "isolate_action", status: "executed", dispatch: { mode: "native", target: "sentinel", operation: "revoke_token" } },
      { node_id: "notify_action", status: "executed", dispatch: { mode: "adapter", target: "power_automate.security_notify_flow", operation: "trigger" } },
    ]);
    expect(result.errors).toEqual([]);
  });

  it("carries tenant and correlation metadata for the SecOps bridge", () => {
    const result = buildSocMonitorWorkflowResult(WORKFLOW, runResult(), new Date(), new Date(), "alert-123", {
      tenant_id: "tenant-a",
      correlation_id: "corr-123",
    });

    expect(result.source_event_id).toBe("alert-123");
    expect(result.tenant_id).toBe("tenant-a");
    expect(result.correlation_id).toBe("corr-123");
  });

  it("records a halted run and a denied gate as errors, not silently", () => {
    const run = runResult({
      policy_check: { type: "gate", decision: { policy_id: "governance.identity.auto_isolate_v2", result: "deny", reason: "conditions not met" } },
      isolate_action: { type: "action", status: "not_authorized", dispatch: null },
    }, true);
    const result = buildSocMonitorWorkflowResult(WORKFLOW, run, new Date(), new Date());

    expect(result.status).toBe("halted");
    expect(result.errors).toEqual([
      "gate 'policy_check' denied: conditions not met",
      "action 'isolate_action' not authorized -- upstream gate did not allow",
    ]);
  });
});

describe("pushToSocMonitor", () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn().mockResolvedValue(new Response(null, { status: 200 }));
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  const PAYLOAD = buildSocMonitorWorkflowResult(WORKFLOW, runResult(), new Date(), new Date());

  it("is a no-op when SOC_MONITOR_INGEST_URL is unset", async () => {
    await pushToSocMonitor({} as Env, PAYLOAD);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("POSTs to the ingest endpoint with the API key header when configured", async () => {
    const env = { SOC_MONITOR_INGEST_URL: "https://soc-monitor.example.com", SOC_MONITOR_INGEST_API_KEY: "secret-key" } as Env;
    await pushToSocMonitor(env, PAYLOAD);

    expect(globalThis.fetch).toHaveBeenCalledWith(
      "https://soc-monitor.example.com/ingest/torq/workflow-result",
      expect.objectContaining({
        method: "POST",
        headers: expect.objectContaining({ "content-type": "application/json", "x-api-key": "secret-key" }),
        body: JSON.stringify(PAYLOAD),
      })
    );
  });

  it("never throws when soc-monitor is unreachable -- this is best-effort telemetry", async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(new Error("connection refused"));
    const env = { SOC_MONITOR_INGEST_URL: "https://soc-monitor.example.com" } as Env;
    await expect(pushToSocMonitor(env, PAYLOAD)).resolves.toBeUndefined();
  });
});
