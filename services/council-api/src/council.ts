import type { Env } from "./env";
import { resolveMode, callLive, ReasonerError, type CouncilMember } from "./reasoners";
import { evaluatePolicy, type Policy, type PolicyDecision } from "./policy";

/**
 * The council deliberation pipeline (the llm-council pattern, adapted): every member answers
 * independently -> answers are anonymized and every member ranks them -> a distinct chairman
 * role synthesizes a final answer -> a Basyrix-native governance gate decides whether the
 * synthesis may be treated as auto-authorized, using a `consensus_score` computed from actual
 * ranking agreement (not an LLM's self-reported confidence) -- the same "don't trust an
 * unverifiable self-report, compute the fact" posture the rest of Basyrix takes toward
 * fail-closed policy evaluation.
 */
export class CouncilError extends Error {}

export interface MemberResponse {
  member_id: string;
  label: string;
  answer: string;
  rationale: string;
  error?: string;
}

export interface PeerRanking {
  ranker_id: string;
  ranked_labels: string[];
  rationale: string;
  error?: string;
}

export interface ChairmanSynthesis {
  chairman_id: string;
  final_answer: string;
  rationale: string;
}

export interface MemberVerification {
  member_id: string;
  verified: boolean;
  issues: string;
  rationale: string;
  error?: string;
}

export interface DeliberationRecord {
  session_id: string;
  query: string;
  members: CouncilMember[];
  chairman_id: string;
  responses: MemberResponse[];
  rankings: PeerRanking[];
  synthesis: ChairmanSynthesis;
  consensus_score: number;
  verifications: MemberVerification[];
  verification_score: number;
  gate_decision: PolicyDecision | null;
  halted: boolean;
  created_at: string;
}

export interface RunCouncilOptions {
  members: CouncilMember[];
  chairman: CouncilMember;
  query: string;
  policies: Record<string, Policy>;
  /** Policy ref gating whether the synthesis may be auto-published; omit to skip gating entirely. */
  gatePolicyRef?: string;
  env: Env;
  /** Test hook: force a specific member's raw model output (any stage), to exercise malformed-response handling. */
  mockOverrides?: Record<string, string>;
  now?: () => Date;
}

const RESPOND_SYSTEM_PROMPT =
  "RESPOND_STAGE: You are one independent member of a council of models. Answer the user's question " +
  'directly and concisely. Respond with ONLY a JSON object {"answer": "<your answer>", "rationale": ' +
  '"<concise evidence-based justification>"} and nothing else — no prose, no code fences.';

const RANK_SYSTEM_PROMPT =
  "RANK_STAGE: You will see several anonymized candidate answers to the same question, labeled " +
  '"Response A", "Response B", etc. Rank them from best to worst by accuracy and insight. Respond with ' +
  'ONLY a JSON object {"ranked_labels": ["Response X", ...], "rationale": "<why this order>"} listing ' +
  "every label exactly once, best first, and nothing else.";

const SYNTHESIZE_SYSTEM_PROMPT =
  "SYNTHESIZE_STAGE: You are the council's chairman. You will see every member's answer and rationale, " +
  "plus how the members ranked each other. Synthesize one final answer that reflects the council's best " +
  'collective judgment. Respond with ONLY a JSON object {"final_answer": "<synthesized answer>", ' +
  '"rationale": "<how you weighed the responses and rankings>"} and nothing else.';

const VERIFY_SYSTEM_PROMPT =
  "VERIFY_STAGE: You are independently fact-checking the council's final synthesized answer against the " +
  "original member responses. Look for unsupported claims, factual errors, or logical gaps the synthesis " +
  'introduced. Respond with ONLY a JSON object {"verified": <true|false>, "issues": "<specific problems ' +
  'found, or an empty string if none>", "rationale": "<why you reached this verdict>"} and nothing else.';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseJsonLoose(text: string): unknown {
  let candidate = text.trim();
  const fenced = candidate.match(/```(?:json)?\s*(\{[\s\S]*?\})\s*```/);
  if (fenced) candidate = fenced[1];
  else if (!candidate.startsWith("{")) {
    const brace = candidate.match(/\{[\s\S]*\}/);
    if (brace) candidate = brace[0];
  }
  return JSON.parse(candidate);
}

/** Deterministic mock text, good enough to parse cleanly at every stage — lets full deliberations run in dev/CI with no live credentials. */
function mockText(systemPrompt: string, userPrompt: string): string {
  if (systemPrompt.startsWith("RESPOND_STAGE")) {
    return JSON.stringify({
      answer: `Mock answer to: ${userPrompt.slice(0, 80)}`,
      rationale: "Deterministic mock rationale based on the query.",
    });
  }
  if (systemPrompt.startsWith("RANK_STAGE")) {
    const labels = [...new Set([...userPrompt.matchAll(/Response [A-Z]/g)].map((m) => m[0]))];
    return JSON.stringify({ ranked_labels: labels, rationale: "Deterministic mock ranking in presented order." });
  }
  if (systemPrompt.startsWith("VERIFY_STAGE")) {
    return JSON.stringify({ verified: true, issues: "", rationale: "Deterministic mock verification found no issues." });
  }
  return JSON.stringify({
    final_answer: "Mock synthesized answer combining the council's responses.",
    rationale: "Deterministic mock synthesis rationale.",
  });
}

async function getMemberText(
  env: Env,
  member: CouncilMember,
  systemPrompt: string,
  userPrompt: string,
  override?: string
): Promise<string> {
  if (override !== undefined) return override;
  const mode = resolveMode(env, member.provider);
  return mode === "mock" ? mockText(systemPrompt, userPrompt) : callLive(env, member, systemPrompt, userPrompt);
}

/**
 * Both ways a member can fail to contribute — the provider call itself errored, or it returned text
 * that doesn't hold the stage's JSON contract — record that member as errored and let the rest of
 * the council carry on. Only the parse failure used to be handled: `getMemberText` was awaited
 * *outside* each stage's try, so a ReasonerError propagated out of `runCouncil`, past the
 * CouncilError handler in index.ts, and reached the caller as an opaque 500. That is how a
 * two-of-three model incompatibility presented as a total outage rather than a degraded council
 * with two members marked errored.
 *
 * The two stay distinguishable in the record — a provider that can't be reached is a different
 * operational problem from a model that answers in prose, and flattening them would hide which one
 * you have.
 */
function stageError(error: unknown, malformed: string): string {
  return error instanceof ReasonerError ? `provider call failed: ${error.message}` : malformed;
}

function shuffle<T>(items: T[]): T[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

const LABEL_POOL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("").map((l) => `Response ${l}`);

export async function runCouncil(options: RunCouncilOptions): Promise<DeliberationRecord> {
  const { members, chairman, query, policies, gatePolicyRef, env, mockOverrides = {}, now = () => new Date() } = options;

  if (members.length < 2) {
    throw new CouncilError("a council needs at least 2 members — a single-member 'council' is just one model, not a deliberation");
  }
  if (!query.trim()) {
    throw new CouncilError("query must not be empty");
  }

  // Within a stage every member call is independent of the others, so each stage runs its members
  // concurrently and the stages stay in sequence (rank needs the answers, synthesis needs the
  // rankings, verification needs the synthesis). They used to be awaited one member at a time: with
  // the five-member default that is 16 live calls in series, each allowed up to the 60s member
  // timeout, so one deliberation took minutes and the browser sat on a request that looked hung.
  // Promise.all over `members.map` keeps the results in member order, and each callback catches its
  // own failure, so a bad member still degrades the council instead of rejecting the whole stage.

  // Stage 1: independent responses.
  const labelAssignment = shuffle(LABEL_POOL.slice(0, members.length));
  const responses: MemberResponse[] = await Promise.all(
    members.map(async (member, i): Promise<MemberResponse> => {
      const label = labelAssignment[i];
      try {
        const text = await getMemberText(env, member, RESPOND_SYSTEM_PROMPT, query, mockOverrides[member.id]);
        const parsed = parseJsonLoose(text);
        if (!isRecord(parsed) || typeof parsed.answer !== "string" || typeof parsed.rationale !== "string" || !parsed.rationale) {
          throw new Error("missing answer/rationale");
        }
        return { member_id: member.id, label, answer: parsed.answer, rationale: parsed.rationale };
      } catch (error) {
        return {
          member_id: member.id,
          label,
          answer: "",
          rationale: "",
          error: stageError(
            error,
            "response did not parse as {answer, rationale} with a non-empty rationale — no silent LLM decisions, fail-closed"
          ),
        };
      }
    })
  );

  const validResponses = responses.filter((r) => !r.error);
  if (validResponses.length === 0) {
    // The per-member reasons are attached, because "every member failed" has two very different
    // causes -- every provider call erroring and every model answering off-contract -- and the
    // operator cannot tell which they have from the headline alone.
    throw new CouncilError(
      "no council member produced a usable response — nothing valid to deliberate on, fail-closed: " +
        responses.map((r) => `[${r.member_id}] ${r.error}`).join("; ")
    );
  }

  // Stage 2: anonymized peer ranking. Every member ranks the *valid* responses (never their own
  // identity is disclosed — labels only), regardless of whether their own response errored.
  const rankPrompt =
    `Question: ${query}\n\n` +
    validResponses.map((r) => `${r.label}:\n${r.answer}`).join("\n\n");
  const validLabels = new Set(validResponses.map((r) => r.label));
  const rankings: PeerRanking[] = await Promise.all(
    members.map(async (member): Promise<PeerRanking> => {
      try {
        const text = await getMemberText(env, member, RANK_SYSTEM_PROMPT, rankPrompt, mockOverrides[member.id]);
        const parsed = parseJsonLoose(text);
        if (
          !isRecord(parsed) ||
          !Array.isArray(parsed.ranked_labels) ||
          parsed.ranked_labels.length !== validLabels.size ||
          !parsed.ranked_labels.every((l: unknown) => typeof l === "string" && validLabels.has(l)) ||
          new Set(parsed.ranked_labels).size !== validLabels.size ||
          typeof parsed.rationale !== "string" ||
          !parsed.rationale
        ) {
          throw new Error("malformed ranking");
        }
        return { ranker_id: member.id, ranked_labels: parsed.ranked_labels as string[], rationale: parsed.rationale };
      } catch (error) {
        return {
          ranker_id: member.id,
          ranked_labels: [],
          rationale: "",
          error: stageError(error, "ranking did not parse as a complete, valid permutation of the presented labels — fail-closed"),
        };
      }
    })
  );

  // consensus_score is computed here, deterministically, from actual ranking agreement — never
  // taken as an LLM's self-reported confidence.
  const validRankings = rankings.filter((r) => !r.error);
  const consensus_score = computeConsensusScore(validRankings);

  // Stage 3: chairman synthesis. Identities are disclosed here (unlike peer ranking) since the
  // chairman's job is honest synthesis, not bias-free comparison.
  const synthesisPrompt =
    `Question: ${query}\n\n` +
    `Member responses:\n` +
    validResponses.map((r) => `[${r.member_id}] ${r.answer}\nRationale: ${r.rationale}`).join("\n\n") +
    `\n\nPeer rankings (by label):\n` +
    validRankings.map((r) => `[${r.ranker_id}] ranked: ${r.ranked_labels.join(" > ")} — ${r.rationale}`).join("\n");
  // The respond, rank and verify stages all wrap their parse; this one did not, so a chairman that
  // answered in prose threw a raw SyntaxError straight out of the handler and the caller got an
  // opaque 500 -- instead of the fail-closed 422 the check immediately below was written to give.
  // A model declining to emit JSON is ordinary, not exceptional: any caller whose query nudges the
  // chairman off-format could reach it, which is exactly how it was found.
  //
  // The chairman's provider call is wrapped for the same reason, but cannot degrade the way a
  // member's can: there is exactly one chairman, and no synthesis at all is a fail-closed 422 with
  // the provider's own message attached, not a 500 the operator has to go read Worker logs to
  // explain.
  let chairmanParsed: unknown;
  try {
    const chairmanText = await getMemberText(env, chairman, SYNTHESIZE_SYSTEM_PROMPT, synthesisPrompt, mockOverrides[chairman.id]);
    chairmanParsed = parseJsonLoose(chairmanText);
  } catch (error) {
    if (error instanceof ReasonerError) {
      throw new CouncilError(`chairman ${chairman.id} could not be reached — provider call failed: ${error.message}`);
    }
    chairmanParsed = null; // falls through to the fail-closed CouncilError below
  }
  if (
    !isRecord(chairmanParsed) ||
    typeof chairmanParsed.final_answer !== "string" ||
    typeof chairmanParsed.rationale !== "string" ||
    !chairmanParsed.rationale
  ) {
    throw new CouncilError("chairman synthesis did not parse as {final_answer, rationale} — no silent LLM decisions, fail-closed");
  }
  const synthesis: ChairmanSynthesis = {
    chairman_id: chairman.id,
    final_answer: chairmanParsed.final_answer,
    rationale: chairmanParsed.rationale,
  };

  // Stage 4: independent verification. Every member fact-checks the chairman's synthesis against
  // the original responses — a synthesis is not "the answer" just because it was produced; it has
  // to survive a second, independent look before it counts as verified.
  const verifyPrompt =
    `Question: ${query}\n\n` +
    `Final synthesized answer: ${synthesis.final_answer}\nSynthesis rationale: ${synthesis.rationale}\n\n` +
    `Original member responses:\n` +
    validResponses.map((r) => `[${r.member_id}] ${r.answer}`).join("\n");
  const verifications: MemberVerification[] = await Promise.all(
    members.map(async (member): Promise<MemberVerification> => {
      try {
        const text = await getMemberText(env, member, VERIFY_SYSTEM_PROMPT, verifyPrompt, mockOverrides[member.id]);
        const parsed = parseJsonLoose(text);
        if (
          !isRecord(parsed) ||
          typeof parsed.verified !== "boolean" ||
          typeof parsed.issues !== "string" ||
          typeof parsed.rationale !== "string" ||
          !parsed.rationale
        ) {
          throw new Error("malformed verification");
        }
        return { member_id: member.id, verified: parsed.verified, issues: parsed.issues, rationale: parsed.rationale };
      } catch (error) {
        return {
          member_id: member.id,
          verified: false,
          issues: "",
          rationale: "",
          error: stageError(error, "verification did not parse as {verified, issues, rationale} — fail-closed, treated as not verified"),
        };
      }
    })
  );
  // Same posture as consensus_score: computed from actual verdicts, and a parse failure counts
  // against verification, never silently drops out of the denominator.
  const verification_score = verifications.filter((v) => v.verified && !v.error).length / verifications.length;

  // Governance gate: does this deliberation's consensus AND verification meet the bar to
  // auto-publish the synthesis? Optional — a caller that only wants the trace can omit gatePolicyRef.
  let gate_decision: PolicyDecision | null = null;
  let halted = false;
  if (gatePolicyRef) {
    gate_decision = evaluatePolicy(policies, gatePolicyRef, {
      consensus_score,
      verification_score,
      query,
      member_count: validResponses.length,
    });
    halted = gate_decision.result !== "allow";
  }

  return {
    session_id: crypto.randomUUID(),
    query,
    members,
    chairman_id: chairman.id,
    responses,
    rankings,
    synthesis,
    consensus_score,
    verifications,
    verification_score,
    gate_decision,
    halted,
    created_at: now().toISOString(),
  };
}

/** Agreement on the top pick: fraction of valid rankings whose #1 choice matches the most common #1 choice. 0 when there are no valid rankings — absence of signal is not treated as consensus. */
function computeConsensusScore(validRankings: PeerRanking[]): number {
  if (validRankings.length === 0) return 0;
  const topPicks = validRankings.map((r) => r.ranked_labels[0]);
  const counts = new Map<string, number>();
  for (const label of topPicks) counts.set(label, (counts.get(label) ?? 0) + 1);
  const modeCount = Math.max(...counts.values());
  return modeCount / validRankings.length;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS council_sessions (
  session_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', ts TEXT NOT NULL, query TEXT NOT NULL, record TEXT NOT NULL)`;

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await db.prepare(SCHEMA).run();
  try {
    await db.prepare("ALTER TABLE council_sessions ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'").run();
  } catch {
    // Existing D1 tables may already have the column; SQLite has no ADD COLUMN IF NOT EXISTS.
  }
  schemaReady = true;
}

export async function writeSession(db: D1Database, record: DeliberationRecord, tenantId = "system"): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare("INSERT INTO council_sessions (session_id, tenant_id, ts, query, record) VALUES (?, ?, ?, ?, ?)")
    .bind(record.session_id, tenantId, record.created_at, record.query, JSON.stringify(record))
    .run();
}

/** What the sessions list shows for one past deliberation; the full record is one `getSession` away. */
export interface SessionSummary {
  session_id: string;
  created_at: string;
  query: string;
  answer: string;
  consensus_score: number | null;
  verification_score: number | null;
  gate_result: string | null;
  halted: boolean;
  member_count: number;
}

/**
 * The tenant's most recent deliberations, newest first.
 *
 * Sessions were written on every run but nothing could list them, so a deliberation was visible
 * only in the response that ran it: leave the page and it was gone, and a saved workspace entry
 * was a bare id with nowhere to open it. Scoped to the caller's own tenant only (no cross-tenant
 * null as `getSession` allows): a list is browsed, and a platform admin should not find another
 * workspace's questions in their history.
 */
export async function listSessions(db: D1Database, tenantId: string, limit = 30): Promise<SessionSummary[]> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT session_id, ts, query, record FROM council_sessions WHERE tenant_id = ? ORDER BY ts DESC LIMIT ?")
    .bind(tenantId, Math.min(Math.max(Math.trunc(limit) || 30, 1), 100))
    .all<{ session_id: string; ts: string; query: string; record: string }>();
  return (results ?? []).map((row) => {
    let record: Partial<DeliberationRecord> = {};
    try {
      record = JSON.parse(row.record) as Partial<DeliberationRecord>;
    } catch {
      // A row that no longer parses is still listed by id and question; opening it will 404-or-fail loudly.
    }
    return {
      session_id: row.session_id,
      created_at: row.ts,
      query: row.query,
      answer: typeof record.synthesis?.final_answer === "string" ? record.synthesis.final_answer : "",
      consensus_score: typeof record.consensus_score === "number" ? record.consensus_score : null,
      verification_score: typeof record.verification_score === "number" ? record.verification_score : null,
      gate_result: record.gate_decision?.result ?? null,
      halted: record.halted === true,
      member_count: Array.isArray(record.members) ? record.members.length : 0,
    };
  });
}

export async function getSession(db: D1Database, sessionId: string, tenantId: string | null = "system"): Promise<DeliberationRecord | null> {
  await ensureSchema(db);
  const row = tenantId === null
    ? await db.prepare("SELECT * FROM council_sessions WHERE session_id = ?").bind(sessionId).first<{ record: string }>()
    : await db.prepare("SELECT * FROM council_sessions WHERE session_id = ? AND tenant_id = ?").bind(sessionId, tenantId).first<{ record: string }>();
  return row ? (JSON.parse(row.record) as DeliberationRecord) : null;
}
