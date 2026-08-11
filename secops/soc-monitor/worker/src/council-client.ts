/**
 * This worker's client for services/council-api: building the triage query, dispatching the
 * deliberation, and reading the result.
 *
 * It exists because reading the result was silently wrong. council-api returns
 * `{ session_id, synthesis: { final_answer, rationale }, ... }`, and both SecOps consumers read
 * `record.id` and `record.synthesis.answer` -- fields that have never existed. Every
 * `council_reviews.synthesis` row has therefore persisted NULL since the feature shipped, and the
 * tests mocked the wrong shape too, so CI stayed green over it.
 *
 * The fix is not to swap the field names, which would leave the next rename equally silent. The
 * fields this worker consumes are declared as a `Pick<>` of council-api's own `DeliberationRecord`
 * (see `Consumed` below), so renaming one over there is a compile error here rather than another
 * column quietly filling with nulls. `import type` erases at build, so this buys the coupling with
 * no runtime dependency -- the same cross-service import path the worker already uses for
 * services/shared/auth.
 */
import type { DeliberationRecord } from "../../../../services/council-api/src/council";
import type { Indicator } from "./store";
import type { Env } from "./env";
import { getTenantSettings } from "../../../../services/shared/auth";

/**
 * A council verdict, constrained to four analyst actions so it can drive a marker's colour.
 *
 * Deliberately a closed set with no default: `parseVerdict` returns null when the chairman didn't
 * produce one, and null renders as "enriched, no verdict". Defaulting an absent verdict to
 * something plausible like "monitor" would be inventing an analyst decision, which is exactly what
 * council-api's own fail-closed parsing refuses to do at every stage.
 */
export type Verdict = "escalate" | "contain" | "monitor" | "dismiss";

/** The exact fields this worker reads. Typed against council-api's record on purpose -- see the
 * module comment. Renaming `session_id` or `synthesis` over there breaks this line; renaming
 * `final_answer` breaks its read in parseDeliberation(). */
type Consumed = Pick<DeliberationRecord, "session_id" | "synthesis" | "consensus_score" | "verification_score" | "halted">;

export interface ParsedDeliberation {
  session_id: string | null;
  final_answer: string | null;
  rationale: string | null;
  consensus_score: number | null;
  verification_score: number | null;
  halted: boolean;
  verdict: Verdict | null;
}

const VERDICT_LINE = /^\s*VERDICT:\s*(escalate|contain|monitor|dismiss)\s*$/i;

/**
 * Reads the verdict off the *first line* of the synthesis, and only if that line is exactly the
 * agreed form. Scanning the whole answer would match the word "escalate" occurring anywhere in the
 * prose -- turning a sentence like "this does not warrant escalate-level response" into an
 * escalation. A strict first-line contract is checkable; keyword-spotting a model's prose is not.
 */
export function parseVerdict(finalAnswer: string | null): Verdict | null {
  const firstLine = (finalAnswer ?? "").split("\n", 1)[0] ?? "";
  const match = VERDICT_LINE.exec(firstLine);
  return match ? (match[1].toLowerCase() as Verdict) : null;
}

/** Pull the fields we consume out of a council-api response body, tolerating anything malformed by
 * yielding null rather than throwing -- a deliberation that came back oddly should still be
 * recorded with whatever survived, not lost. */
export function parseDeliberation(raw: unknown): ParsedDeliberation {
  const record = (raw ?? {}) as Partial<Consumed>;
  const synthesis = record.synthesis;
  const final_answer = typeof synthesis?.final_answer === "string" ? synthesis.final_answer : null;
  return {
    session_id: typeof record.session_id === "string" ? record.session_id : null,
    final_answer,
    rationale: typeof synthesis?.rationale === "string" ? synthesis.rationale : null,
    consensus_score: typeof record.consensus_score === "number" ? record.consensus_score : null,
    verification_score: typeof record.verification_score === "number" ? record.verification_score : null,
    halted: record.halted === true,
    verdict: parseVerdict(final_answer),
  };
}

/** The triage prompt for a single indicator. Kept here rather than inline in the route so the
 * incident equivalent can sit beside it and share the dispatch path unchanged. */
export function buildIndicatorTriageQuery(indicator: Indicator): string {
  return (
    `Triage this threat indicator for a SecOps analyst. Indicator type: ${indicator.indicator_type}. ` +
    `Value: ${indicator.value}. Source: ${indicator.source}${indicator.feed_source ? ` (${indicator.feed_source})` : ""}. ` +
    `Reported threat level: ${indicator.threat_level}, confidence: ${indicator.confidence}. ` +
    `Region: ${indicator.region ?? "unknown"}. Last seen: ${indicator.last_seen ?? "unknown"}. ` +
    `Assess likely severity, recommended analyst action, and whether this warrants an automated response workflow.`
  );
}

/**
 * The verdict instruction that used to be appended here, and why it isn't.
 *
 * Asking the council to open its answer with `VERDICT: <escalate|contain|monitor|dismiss>` broke
 * deliberation outright in production. The `query` is not addressed to one model -- council-api
 * feeds the same string to the respond, rank, synthesize and verify stages, each of which demands
 * its own JSON shape. A formatting instruction inside it therefore fights all four, and the
 * default members are 8B llamas that cannot hold "emit this JSON, and inside one field use that
 * text layout". Both wordings tried failed live: the first collapsed the chairman's synthesis, the
 * second collapsed every member's response.
 *
 * So no verdict is requested, and `parseVerdict` simply finds none -- which surfaces honestly as
 * "enriched, no verdict" rather than a value inferred from prose or, worse, derived from the
 * consensus/verification scores and presented as if a human-style judgement had been made. The
 * scores measure agreement, not severity; dressing them up as an analyst decision would be
 * inventing exactly the thing this pipeline refuses to invent elsewhere.
 *
 * The parser and the `verdict` column stay: they cost nothing, and the moment council-api can take
 * a response schema (or the chairman is a model that honours one), this becomes a one-line change
 * rather than a migration. That is the real fix and it belongs in council-api.
 */
export const VERDICT_NOT_REQUESTED = true;

export type DispatchResult =
  | { ok: true; parsed: ParsedDeliberation; raw: Record<string, unknown> }
  | { ok: false; status: 501 | 502; detail: string };

export interface DispatchOptions {
  gate_policy_ref?: unknown;
  /** BYOK provider keys forwarded from the browser. Passed straight through and never persisted --
   * council-api overlays them onto its env for that one call only. */
  api_keys?: unknown;
  /** The tenant's configured council, so an enrichment run from the map uses the same models as a
   * deliberation started in the Council designer. Omitted, council-api falls back to its own
   * defaults -- which is the correct behaviour for a tenant that has never chosen. */
  members?: unknown;
  chairman?: unknown;
}

/**
 * The council a tenant has configured in Profile Settings, or null to let council-api decide.
 *
 * Read from AUTH_DB (this Worker already binds it read-only for authentication), not by calling
 * auth-api -- same "verify locally, don't add a network hop" pattern the auth middleware uses.
 * Anything malformed yields null rather than a partial council: sending one member would fail
 * council-api's two-member minimum, and sending a member with no model would fail at inference.
 */
export async function configuredCouncil(
  db: D1Database,
  tenantId: string
): Promise<{ members: unknown[]; chairman: unknown } | null> {
  try {
    const { settings } = await getTenantSettings(db, tenantId);
    const council = settings?.council as { members?: unknown; chairman?: unknown } | undefined;
    const members = Array.isArray(council?.members)
      ? council.members.filter((m) => m && typeof (m as { model?: unknown }).model === "string")
      : [];
    if (members.length < 2) return null;
    return { members, chairman: council?.chairman };
  } catch {
    return null; // a settings read must never block enrichment
  }
}

/**
 * Dispatch a deliberation, preferring the service binding over a public round-trip.
 *
 * The binding dispatches to council-api over Cloudflare's internal network, avoiding the DNS + TLS
 * + internet hop and -- more importantly -- continuing to work if the backends are ever taken off
 * their public workers.dev hostnames, which is the direction this platform should move. The URL
 * fetch stays only as a fallback for environments where the binding isn't configured.
 *
 * The binding is transport, not trust: council-api still authenticates the call, so the caller's
 * credentials have to be forwarded or it resolves to `guest` and gets a 401.
 */
export async function dispatchDeliberation(
  env: Pick<Env, "COUNCIL_API" | "COUNCIL_API_URL">,
  forwardHeaders: Record<string, string>,
  query: string,
  options: DispatchOptions = {}
): Promise<DispatchResult> {
  if (!env.COUNCIL_API && !env.COUNCIL_API_URL) {
    return { ok: false, status: 501, detail: "council-api is not reachable: neither the COUNCIL_API service binding nor COUNCIL_API_URL is configured" };
  }

  // With the binding present this hostname is never dialled -- but a URL is still needed to build a
  // well-formed Request, and it's what the fallback path actually uses.
  const councilUrl = env.COUNCIL_API_URL ?? "https://council-api.internal";
  const request = new Request(`${councilUrl}/council/deliberate`, {
    method: "POST",
    headers: { "content-type": "application/json", ...forwardHeaders },
    body: JSON.stringify({ query, gate_policy_ref: options.gate_policy_ref, api_keys: options.api_keys, members: options.members, chairman: options.chairman }),
  });

  let response: Response;
  try {
    response = env.COUNCIL_API ? await env.COUNCIL_API.fetch(request) : await fetch(request);
  } catch (error) {
    return { ok: false, status: 502, detail: `council-api unreachable: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (!response.ok) {
    return { ok: false, status: 502, detail: `council-api returned ${response.status}: ${await response.text()}` };
  }

  const raw = (await response.json()) as Record<string, unknown>;
  return { ok: true, parsed: parseDeliberation(raw), raw };
}

/** The credential headers worth forwarding to council-api, in the order they're checked. */
export const FORWARDED_AUTH_HEADERS = ["cookie", "authorization", "x-api-key"] as const;
