/**
 * What leaves this Worker on behalf of a situation: the bounded AI context packet, the Council
 * triage query built from it, and the calls into services/secops-api (policy decision, workflow
 * run) that carry the situation id as the cross-service correlation id.
 *
 * The packet is the single place evidence is selected for a model. Nothing else in this Worker
 * builds a prompt from raw rows, so "what did the AI see?" is always answerable from the packet's
 * `source_ids` and `bounds` -- the provenance MVP 1 requires -- and a tenant's whole dataset can
 * never leak into a prompt by accident, because the packet caps every list and every string.
 */
import type { OperationalSituation } from "./situations";
import type { CouncilReview, DashboardEvent, Indicator, WorkflowResult } from "./store";
import type { Env } from "./env";

export interface SituationEvidence {
  alerts: DashboardEvent[];
  indicators: Indicator[];
  workflow_results: WorkflowResult[];
  council_reviews: CouncilReview[];
}

/** Caps applied when building a packet. Exposed so the packet can state which bounds produced it. */
export interface PacketBounds {
  max_alerts: number;
  max_indicators: number;
  max_workflow_results: number;
  max_council_reviews: number;
  max_text_chars: number;
}

export const DEFAULT_PACKET_BOUNDS: PacketBounds = {
  max_alerts: 10,
  max_indicators: 10,
  max_workflow_results: 5,
  max_council_reviews: 3,
  max_text_chars: 600,
};

export const CONTEXT_PACKET_VERSION = "1.0";

export interface ContextPacket {
  packet_version: string;
  built_at: string;
  situation: {
    id: string;
    correlation_id: string;
    tenant_id: string;
    customer_id: string;
    title: string;
    category: string;
    severity: string;
    confidence: number;
    status: string;
    entities: OperationalSituation["entities"];
    source_systems: string[];
    alert_count: number;
    duplicate_count: number;
    grouping_reasons: string[];
    first_seen: string;
    last_seen: string;
  };
  alerts: Array<{ id: string; timestamp: string; title: string; severity: string; confidence: number; status: string; sources: string[]; summary: string; duplicate: boolean }>;
  indicators: Array<{ id: string; type: string; value: string; threat_level: string; confidence: number; source: string; last_seen: string | null }>;
  workflow_results: Array<{ id: string; workflow: string; status: string; started_at: string; decisions: number; actions: number; errors: string[] }>;
  council_reviews: Array<{ id: string; created_at: string; verdict: string | null; consensus_score: number | null; verification_score: number | null; synthesis: string | null }>;
  /** Every stored record the packet drew on, by table. This is what gets persisted as the AI's
   * context provenance: the ids, not the content. */
  source_ids: { alerts: string[]; indicators: string[]; workflow_results: string[]; council_reviews: string[] };
  bounds: PacketBounds;
  /** Counts that were cut by the bounds, so a reader knows the packet is a sample, not the whole. */
  truncated: { alerts: number; indicators: number; workflow_results: number; council_reviews: number };
}

function clip(text: string | null | undefined, max: number): string {
  const s = (text ?? "").trim();
  return s.length <= max ? s : `${s.slice(0, max - 1)}…`;
}

export function buildContextPacket(
  situation: OperationalSituation,
  evidence: SituationEvidence,
  bounds: PacketBounds = DEFAULT_PACKET_BOUNDS,
  now: Date = new Date()
): ContextPacket {
  const duplicates = new Set(situation.duplicate_alert_ids);
  // Newest first, then cut: the most recent activity is what the analyst is reacting to.
  const alerts = [...evidence.alerts].sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, bounds.max_alerts);
  const indicators = evidence.indicators.slice(0, bounds.max_indicators);
  const workflows = [...evidence.workflow_results].sort((a, b) => b.started_at.localeCompare(a.started_at)).slice(0, bounds.max_workflow_results);
  const reviews = [...evidence.council_reviews].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, bounds.max_council_reviews);

  return {
    packet_version: CONTEXT_PACKET_VERSION,
    built_at: now.toISOString(),
    situation: {
      id: situation.id,
      correlation_id: situation.correlation_id,
      tenant_id: situation.tenant_id,
      customer_id: situation.customer_id,
      title: clip(situation.title, bounds.max_text_chars),
      category: situation.category,
      severity: situation.severity,
      confidence: situation.confidence,
      status: situation.status,
      entities: situation.entities,
      source_systems: situation.source_systems,
      alert_count: situation.alert_ids.length,
      duplicate_count: situation.duplicate_alert_ids.length,
      grouping_reasons: situation.grouping_reasons.slice(-bounds.max_alerts).map((r) => clip(r, bounds.max_text_chars)),
      first_seen: situation.first_seen,
      last_seen: situation.last_seen,
    },
    alerts: alerts.map((a) => ({
      id: a.event_id,
      timestamp: a.timestamp,
      title: clip(a.title, bounds.max_text_chars),
      severity: a.severity,
      confidence: a.confidence,
      status: a.status,
      sources: a.source_systems,
      summary: clip(a.summary, bounds.max_text_chars),
      duplicate: duplicates.has(a.event_id),
    })),
    indicators: indicators.map((i) => ({
      id: i.id,
      type: i.indicator_type,
      value: clip(i.value, bounds.max_text_chars),
      threat_level: i.threat_level,
      confidence: i.confidence,
      source: i.feed_source ?? i.source,
      last_seen: i.last_seen,
    })),
    workflow_results: workflows.map((w) => ({
      id: w.id,
      workflow: clip(w.workflow_name, bounds.max_text_chars),
      status: w.status,
      started_at: w.started_at,
      decisions: w.decisions.length,
      actions: w.actions_taken.length,
      errors: w.errors.slice(0, 3).map((e) => clip(e, bounds.max_text_chars)),
    })),
    council_reviews: reviews.map((r) => ({
      id: r.id,
      created_at: r.created_at,
      verdict: r.verdict ?? null,
      consensus_score: r.consensus_score,
      verification_score: r.verification_score,
      synthesis: r.synthesis === null ? null : clip(r.synthesis, bounds.max_text_chars),
    })),
    source_ids: {
      alerts: alerts.map((a) => a.event_id),
      indicators: indicators.map((i) => i.id),
      workflow_results: workflows.map((w) => w.id),
      council_reviews: reviews.map((r) => r.id),
    },
    bounds,
    truncated: {
      alerts: Math.max(0, evidence.alerts.length - alerts.length),
      indicators: Math.max(0, evidence.indicators.length - indicators.length),
      workflow_results: Math.max(0, evidence.workflow_results.length - workflows.length),
      council_reviews: Math.max(0, evidence.council_reviews.length - reviews.length),
    },
  };
}

/**
 * The Council triage query for a situation. Plain prose built only from the packet, so what the
 * models see is exactly what the packet records. No verdict-format instruction, for the reason
 * documented on VERDICT_NOT_REQUESTED in council-client.ts.
 */
export function buildSituationTriageQuery(packet: ContextPacket, memory: string[] = [], question?: string): string {
  const s = packet.situation;
  const lines: string[] = [
    `Triage this operational security situation for a SecOps analyst.`,
    `Situation: ${s.title} (category ${s.category}, severity ${s.severity}, confidence ${s.confidence}, status ${s.status}).`,
    `Customer: ${s.customer_id}. Sources: ${s.source_systems.join(", ") || "unknown"}. Active ${s.first_seen} to ${s.last_seen}.`,
    `${s.alert_count} alert${s.alert_count === 1 ? "" : "s"} grouped, ${s.duplicate_count} of them exact duplicates.`,
  ];
  if (s.entities.length > 0) lines.push(`Entities: ${s.entities.map((e) => `${e.kind} ${e.value}`).join("; ")}.`);
  if (packet.alerts.length > 0) {
    lines.push(`Alerts (newest first):`);
    for (const a of packet.alerts) lines.push(`- [${a.severity}] ${a.title} (${a.sources.join("/")}, ${a.timestamp})${a.duplicate ? " [duplicate]" : ""}: ${a.summary}`);
  }
  if (packet.indicators.length > 0) {
    lines.push(`Linked indicators:`);
    for (const i of packet.indicators) lines.push(`- ${i.type} ${i.value} (${i.threat_level}, ${i.source})`);
  }
  if (packet.workflow_results.length > 0) {
    lines.push(`Governed workflow runs so far:`);
    for (const w of packet.workflow_results) lines.push(`- ${w.workflow}: ${w.status}, ${w.decisions} decisions, ${w.actions} actions${w.errors.length ? `, errors: ${w.errors.join(" | ")}` : ""}`);
  }
  if (packet.council_reviews.length > 0) {
    lines.push(`Earlier situation reviews:`);
    for (const r of packet.council_reviews) lines.push(`- ${r.created_at}: ${r.synthesis ?? "(no synthesis)"}`);
  }
  // Team memory from Bashir (bashir.ts councilBrief), when there is any.
  lines.push(...memory);
  if (question && question.trim()) {
    lines.push(`The analyst asks: ${question.trim()}`);
    lines.push(`Answer that question directly, grounded in the evidence and the team's earlier decisions above, then give the analyst's next step.`);
  } else {
    lines.push(
      `Assess likely severity and what is most probably happening, recommend the analyst's next action, and say whether this warrants an automated response workflow. Ground every claim in the evidence above.`
    );
  }
  return lines.join("\n");
}

/**
 * The context handed to services/secops-api's deterministic policy gate. Flat, so policy
 * conditions can address `situation.severity`, `situation.confidence`, `triage.decision` and so on.
 * `triage` is filled from the caller's explicit assessment or from the latest Council review --
 * never invented here: a policy that requires `triage.decision == "compromise"` must fail closed
 * when nobody has made that call.
 */
export function buildDecisionContext(
  situation: OperationalSituation,
  triage: { decision?: unknown; confidence?: unknown; rationale?: unknown } | null,
  latestReview: CouncilReview | null,
  bashir: Record<string, unknown> | null = null
): Record<string, unknown> {
  const context: Record<string, unknown> = {
    situation: {
      id: situation.id,
      customer_id: situation.customer_id,
      category: situation.category,
      severity: situation.severity,
      confidence: situation.confidence,
      status: situation.status,
      alert_count: situation.alert_ids.length,
      duplicate_count: situation.duplicate_alert_ids.length,
      source_systems: situation.source_systems,
      entities: situation.entities,
    },
    situation_id: situation.id,
    correlation_id: situation.correlation_id,
  };
  // Bashir's lean over the team's labelled precedents (bashir.ts gateContext). Absent when Bashir
  // wasn't consulted, so a policy that reads bashir.* fails closed rather than guessing.
  if (bashir) context.bashir = bashir;
  if (triage && (triage.decision !== undefined || triage.confidence !== undefined)) {
    context.triage = {
      decision: triage.decision ?? null,
      confidence: typeof triage.confidence === "number" ? triage.confidence : null,
      rationale: typeof triage.rationale === "string" ? triage.rationale : null,
      source: "analyst",
    };
  } else if (latestReview) {
    context.triage = {
      decision: latestReview.verdict ?? null,
      confidence: latestReview.consensus_score,
      rationale: latestReview.synthesis,
      source: "council",
      council_review_id: latestReview.id,
    };
  }
  return context;
}

/** The trigger event for a workflow run started from a situation. Entities are flattened to the
 * field names the seed workflows already template on (`{{trigger.user_id}}`, `{{trigger.token_id}}`
 * and so on) where a mapping is unambiguous; everything else is available under `entities`. */
export function buildTriggerEvent(situation: OperationalSituation, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const byKind = (kind: string) => situation.entities.find((e) => e.kind === kind)?.value;
  return {
    id: situation.id,
    situation_id: situation.id,
    correlation_id: situation.correlation_id,
    source: situation.source_systems[0] ?? "secops-portal",
    alert_type: situation.category,
    title: situation.title,
    severity: situation.severity,
    confidence: situation.confidence,
    user_id: byKind("user"),
    host: byKind("host"),
    ip: byKind("ip"),
    entities: situation.entities,
    alert_ids: situation.alert_ids,
    ...extra,
  };
}

export type SecOpsApiResult =
  | { ok: true; status: number; body: Record<string, unknown> }
  | { ok: false; status: 501 | 502 | number; detail: string; body?: unknown };

/**
 * Call services/secops-api on the caller's behalf.
 *
 * Same transport pattern as council-client.ts: the service binding when configured, the public URL
 * as fallback. The caller's own credentials are forwarded (the binding is transport, not trust),
 * and `x-correlation-id` is set to the situation id -- secops-api's shared auth middleware adopts
 * that header as the request's correlation id, so its audit rows and the workflow result it pushes
 * back over the bridge all carry the situation id without secops-api knowing what a situation is.
 */
export async function callSecOpsApi(
  env: Pick<Env, "SECOPS_API" | "SECOPS_API_URL">,
  forwardHeaders: Record<string, string>,
  path: string,
  body: unknown,
  correlationId: string
): Promise<SecOpsApiResult> {
  if (!env.SECOPS_API && !env.SECOPS_API_URL) {
    return { ok: false, status: 501, detail: "secops-api is not reachable: neither the SECOPS_API service binding nor SECOPS_API_URL is configured" };
  }
  const base = (env.SECOPS_API_URL ?? "https://secops-api.internal").replace(/\/$/, "");
  const request = new Request(`${base}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-correlation-id": correlationId, ...forwardHeaders },
    body: JSON.stringify(body),
  });
  let response: Response;
  try {
    response = env.SECOPS_API ? await env.SECOPS_API.fetch(request) : await fetch(request);
  } catch (error) {
    return { ok: false, status: 502, detail: `secops-api unreachable: ${error instanceof Error ? error.message : String(error)}` };
  }
  let parsed: unknown = null;
  try {
    parsed = await response.json();
  } catch {
    // a non-JSON body is reported below as-is
  }
  if (!response.ok) {
    const detail = typeof (parsed as { detail?: unknown })?.detail === "string" ? (parsed as { detail: string }).detail : `secops-api returned ${response.status}`;
    // A 4xx from secops-api is the caller's problem (bad policy ref, missing permission) and is
    // passed through with its status; a 5xx is reported as a 502 from this side.
    return { ok: false, status: response.status >= 500 ? 502 : response.status, detail, body: parsed };
  }
  return { ok: true, status: response.status, body: (parsed ?? {}) as Record<string, unknown> };
}
