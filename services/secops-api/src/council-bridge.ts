import type { CompiledWorkflow, RunResult } from "./engine";
import type { Env } from "./env";
import type { DeliberationRecord } from "../../council-api/src/council";

export interface CouncilEscalation {
  query: string;
  synthesis: string | null;
  consensus_score: number | null;
  verification_score: number | null;
  gate_authorized: boolean;
  session_id: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Builds a structured escalation query from a halted run so council members have full context:
 * which workflow, which gate denied, what the triage produced, and what action was blocked. */
export function buildEscalationQuery(
  workflow: CompiledWorkflow,
  run: RunResult,
  triggerEvent: Record<string, unknown>
): string {
  const lines: string[] = [
    `Escalation for review — Basyrix SecOps Decision Engine halted a workflow pending human or council authorization.`,
    ``,
    `Workflow: ${workflow.name} (${workflow.id} v${workflow.version})`,
    `Engine: ${workflow.engine_origin}`,
  ];

  if (triggerEvent.alert_type || triggerEvent.source) {
    lines.push(`Trigger: ${triggerEvent.alert_type ?? ""} from ${triggerEvent.source ?? "unknown"}`);
  }

  for (const [nodeId, result] of Object.entries(run.nodes)) {
    if (!isRecord(result)) continue;
    if (result.type === "reason" && isRecord(result.output)) {
      lines.push(
        ``,
        `Triage (${nodeId}): decision=${result.output.decision ?? "unknown"}, confidence=${result.output.confidence ?? "unknown"}`,
        `Rationale: ${result.output.rationale ?? "none provided"}`
      );
    }
    if (result.type === "gate" && isRecord(result.decision)) {
      lines.push(
        ``,
        `Gate (${nodeId}) — policy: ${result.decision.policy_id ?? "unknown"}, result: ${result.decision.result ?? "unknown"}`,
        `Reason: ${result.decision.reason ?? "none"}`
      );
    }
  }

  lines.push(
    ``,
    `The council's task: review the triage evidence and gate decision above. Assess whether the blocked action should be authorized as a justified exception, or whether the denial should stand. State your recommendation clearly and the key factors that determine it.`
  );

  return lines.join("\n");
}

/** Calls council-api's /council/deliberate with the escalation query. Best-effort — never throws.
 * A council-api outage must not fail or slow a real workflow run; this is advisory, not blocking. */
export async function requestCouncilEscalation(
  env: Env,
  query: string
): Promise<CouncilEscalation | null> {
  // council-api authenticates /council/deliberate and gives an anonymous caller the guest identity, which
  // holds no `deliberate` grant (401). Escalation therefore needs a scoped service key; without one the
  // call could only ever be rejected, so skip it rather than spend a round trip on a guaranteed 401.
  if (!env.COUNCIL_API_KEY || (!env.COUNCIL_API && !env.COUNCIL_API_URL)) return null;
  try {
    // Binding first: dispatch stays on Cloudflare's internal network (no public DNS/TLS hop), and
    // council-api keeps workers_dev off so its public hostname is not reachable anyway.
    const init: RequestInit = {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": env.COUNCIL_API_KEY },
      body: JSON.stringify({ query }),
    };
    const response = env.COUNCIL_API
      ? await env.COUNCIL_API.fetch(new Request("https://council-api/council/deliberate", init))
      : await fetch(`${env.COUNCIL_API_URL!.replace(/\/$/, "")}/council/deliberate`, init);
    if (!response.ok) return null;
    // Typed against council-api's own record rather than a hand-written guess. This read was wrong
    // for the entire life of the feature -- it looked for `id` and `synthesis.answer`, which
    // council-api has never emitted, so every council_escalation.synthesis was null while the
    // scores beside it looked fine. Declaring the fields via Pick<> makes a rename over there a
    // compile error here instead of another silently-null column.
    const record = (await response.json()) as Partial<
      Pick<DeliberationRecord, "session_id" | "synthesis" | "consensus_score" | "verification_score">
    >;
    // council-api's governance.council.auto_publish_v1 requires consensus >= 0.7 AND verification >= 0.7
    const consensus = typeof record.consensus_score === "number" ? record.consensus_score : null;
    const verification = typeof record.verification_score === "number" ? record.verification_score : null;
    const gateAuthorized = consensus !== null && verification !== null && consensus >= 0.7 && verification >= 0.7;
    return {
      query,
      synthesis: typeof record.synthesis?.final_answer === "string" ? record.synthesis.final_answer : null,
      consensus_score: consensus,
      verification_score: verification,
      gate_authorized: gateAuthorized,
      session_id: typeof record.session_id === "string" ? record.session_id : null,
    };
  } catch {
    return null;
  }
}
