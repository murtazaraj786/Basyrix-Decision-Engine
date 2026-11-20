/**
 * Bashir: memory and recall over a tenant's own situations and analyst verdicts.
 *
 * This module is pure -- no D1, no fetch -- for the same reason situations.ts is: everything it
 * says to an analyst has to be explainable and reproducible. It does three things:
 *
 *   recall     Which past situations look like this one, and exactly why (shared entities,
 *              title overlap, same category). Every precedent is a real situation id.
 *   memory     What happened the last times each entity in this situation (a user, an IP, a host)
 *              showed up, including what analysts concluded.
 *   outlook    What analysts decided on the labelled precedents. It needs at least
 *              MIN_LABELLED_PRECEDENTS before it leans either way, and it only ever *suggests*:
 *              closing, isolating or anything else still goes through a person and the policy gate.
 *
 * The learning signal is the analyst verdict (true positive, false positive, benign) recorded per
 * situation. Nothing here is a model weight; it is counting over evidence the analyst can open.
 * Entities are weighted by rarity (an IP seen in two situations says more than a domain every
 * situation shares), and over-common entities are ignored when grouping campaigns so one shared
 * mail gateway doesn't merge the whole queue into a single blob.
 */
import type { OperationalSituation, Severity, SituationEntity } from "./situations";
import { isActionableFamily } from "./intel";

export type Verdict = "true_positive" | "false_positive" | "benign";
export const VERDICTS: readonly Verdict[] = ["true_positive", "false_positive", "benign"];
export const VERDICT_LABEL: Record<Verdict, string> = { true_positive: "true positive", false_positive: "false positive", benign: "benign" };

export interface SituationVerdict {
  situation_id: string;
  tenant_id: string;
  verdict: Verdict;
  note: string | null;
  decided_by: string | null;
  decided_at: string;
}

export type VerdictTally = Record<Verdict, number>;

export interface Precedent {
  id: string;
  title: string;
  severity: Severity;
  status: string;
  category: string;
  last_seen: string;
  verdict: Verdict | null;
  score: number;
  why: string[];
}

export interface EntityMemory {
  kind: string;
  value: string;
  /** Other situations (not this one) this entity appeared in. */
  seen_in: number;
  open: number;
  verdicts: VerdictTally;
  last_seen: string | null;
  situation_ids: string[];
}

export interface Outlook {
  /** Precedents that carry an analyst verdict. */
  labelled: number;
  verdicts: VerdictTally;
  lean: Verdict | null;
  /** 0..1, share of the leading verdict scaled down while the sample is small. */
  confidence: number;
  summary: string;
}

/** One entity of the situation found in the threat-intel feeds. */
export interface IntelFinding {
  kind: string;
  value: string;
  source: string;
  family: string | null;
  indicator_type: string;
  indicator_value: string;
  threat_level: string;
  confidence: number;
  last_seen: string | null;
  /** C2, malware delivery or phishing: the kind of match a blocking response is for. */
  actionable: boolean;
}

export interface BashirReport {
  situation_id: string;
  precedents: Precedent[];
  memory: EntityMemory[];
  intel: IntelFinding[];
  outlook: Outlook;
  guardrail: string;
}

/** Shape store.ts findIndicatorsForEntities hits into findings: one per (entity, source, family),
 * strongest first, so the same IP listed by three feeds reads as three corroborating sources. */
export function intelFindings(hits: Array<{ kind: string; value: string; indicator: { source: string; feed_source: string | null; indicator_type: string; value: string; threat_level: string; confidence: number; last_seen: string | null } }>): IntelFinding[] {
  const out = new Map<string, IntelFinding>();
  for (const h of hits) {
    const key = `${h.kind}|${h.value}|${h.indicator.source}|${h.indicator.feed_source ?? ""}`;
    const prev = out.get(key);
    if (prev && prev.confidence >= h.indicator.confidence) continue;
    out.set(key, {
      kind: h.kind, value: h.value, source: h.indicator.source, family: h.indicator.feed_source,
      indicator_type: h.indicator.indicator_type, indicator_value: h.indicator.value,
      threat_level: h.indicator.threat_level, confidence: h.indicator.confidence, last_seen: h.indicator.last_seen,
      actionable: isActionableFamily(h.indicator.feed_source, h.indicator.indicator_type) || /openphish|feodo/i.test(h.indicator.source),
    });
  }
  const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  return [...out.values()].sort((a, b) => Number(b.actionable) - Number(a.actionable) || (rank[b.threat_level] ?? 0) - (rank[a.threat_level] ?? 0) || b.confidence - a.confidence);
}

export const MIN_LABELLED_PRECEDENTS = 3;
const LEAN_SHARE = 0.75;
const MAX_PRECEDENTS = 5;
const MIN_SCORE = 0.2;
const GUARDRAIL = "Bashir suggests, it never acts. Closing or containing still needs an analyst, and every action crosses a policy gate that writes an audit row.";

const STOPWORDS = new Set(["the", "and", "for", "from", "with", "into", "via", "on", "to", "of", "in", "a", "an", "by", "at", "is", "was", "two", "new"]);

export function entityKey(e: SituationEntity): string {
  return `${String(e.kind).toLowerCase()}:${String(e.value).trim().toLowerCase()}`;
}

function titleTokens(title: string): Set<string> {
  return new Set(
    String(title || "")
      .toLowerCase()
      .split(/[^a-z0-9.@_-]+/)
      .filter((t) => t.length > 2 && !STOPWORDS.has(t))
  );
}

function jaccard(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  return inter / (a.size + b.size - inter);
}

function emptyTally(): VerdictTally {
  return { true_positive: 0, false_positive: 0, benign: 0 };
}

/** How many situations each entity appears in. Rarer entities carry more weight in recall. */
function documentFrequency(situations: OperationalSituation[]): Map<string, number> {
  const df = new Map<string, number>();
  for (const s of situations) {
    for (const k of new Set((s.entities || []).map(entityKey))) df.set(k, (df.get(k) ?? 0) + 1);
  }
  return df;
}

function idf(df: Map<string, number>, key: string, total: number): number {
  return Math.log(1 + total / Math.max(1, df.get(key) ?? 1));
}

/**
 * Everything Bashir knows about one situation. `history` is the tenant's situations (the target
 * may be in it; it is skipped). `verdicts` maps situation id -> latest analyst verdict.
 */
export function analyzeSituation(target: OperationalSituation, history: OperationalSituation[], verdicts: Map<string, SituationVerdict>, intel: IntelFinding[] = []): BashirReport {
  const others = history.filter((s) => s.id !== target.id);
  const all = [target, ...others];
  const df = documentFrequency(all);
  const total = all.length;

  const targetKeys = [...new Set((target.entities || []).map(entityKey))];
  const targetWeight = targetKeys.reduce((sum, k) => sum + idf(df, k, total), 0);
  const targetTitle = titleTokens(target.title);
  const byKey = new Map((target.entities || []).map((e) => [entityKey(e), e] as const));

  const precedents: Precedent[] = [];
  for (const s of others) {
    const keys = new Set((s.entities || []).map(entityKey));
    const shared = targetKeys.filter((k) => keys.has(k));
    const entityScore = targetWeight > 0 ? shared.reduce((sum, k) => sum + idf(df, k, total), 0) / targetWeight : 0;
    const titleSim = jaccard(targetTitle, titleTokens(s.title));
    const sameCategory = !!target.category && target.category === s.category;
    const score = 0.6 * entityScore + 0.3 * titleSim + 0.1 * (sameCategory ? 1 : 0);
    if (score < MIN_SCORE || (shared.length === 0 && titleSim < 0.5)) continue;
    const why: string[] = [];
    for (const k of shared.slice(0, 3)) {
      const e = byKey.get(k)!;
      why.push(`shares ${e.kind} ${e.value}`);
    }
    if (shared.length > 3) why.push(`and ${shared.length - 3} more shared entities`);
    if (titleSim >= 0.3) why.push(`title ${Math.round(titleSim * 100)}% similar`);
    if (sameCategory) why.push(`same category (${s.category})`);
    precedents.push({
      id: s.id, title: s.title, severity: s.severity, status: s.status, category: s.category, last_seen: s.last_seen,
      verdict: verdicts.get(s.id)?.verdict ?? null, score: Math.round(score * 100) / 100, why,
    });
  }
  precedents.sort((a, b) => b.score - a.score || b.last_seen.localeCompare(a.last_seen));
  const top = precedents.slice(0, MAX_PRECEDENTS);

  const memory: EntityMemory[] = targetKeys.map((k) => {
    const e = byKey.get(k)!;
    const hits = others.filter((s) => (s.entities || []).some((x) => entityKey(x) === k));
    const tally = emptyTally();
    for (const s of hits) {
      const v = verdicts.get(s.id)?.verdict;
      if (v) tally[v]++;
    }
    const last = hits.map((s) => s.last_seen).sort().pop() ?? null;
    return {
      kind: e.kind, value: e.value, seen_in: hits.length, open: hits.filter((s) => s.status !== "closed").length,
      verdicts: tally, last_seen: last, situation_ids: hits.map((s) => s.id).slice(0, 10),
    };
  }).sort((a, b) => b.seen_in - a.seen_in);

  return { situation_id: target.id, precedents: top, memory, intel, outlook: outlookFor(top, intel), guardrail: GUARDRAIL };
}

/** What the labelled precedents say. Silent until there are enough of them to mean something. */
export function outlookFor(precedents: Precedent[], intel: IntelFinding[] = []): Outlook {
  const tally = emptyTally();
  for (const p of precedents) if (p.verdict) tally[p.verdict]++;
  const labelled = tally.true_positive + tally.false_positive + tally.benign;
  if (labelled < MIN_LABELLED_PRECEDENTS) {
    const strong = intel.filter((f) => f.actionable);
    const intelLine = strong.length
      ? `${strong[0].kind} ${strong[0].value} is listed by ${strong[0].source}${strong[0].family ? ` as ${strong[0].family}` : ""}${strong.length > 1 ? `, with ${strong.length - 1} more feed match${strong.length > 2 ? "es" : ""}` : ""}. `
      : intel.length
        ? `${intel[0].kind} ${intel[0].value} appears in ${intel[0].source}${intel[0].family ? ` (${intel[0].family})` : ""}. `
        : "";
    return {
      labelled, verdicts: tally, lean: null, confidence: 0,
      summary: intelLine + (precedents.length === 0
        ? "No similar situations in this workspace yet; Bashir learns from the verdicts analysts record."
        : `${labelled} of ${MIN_LABELLED_PRECEDENTS} labelled precedents needed before Bashir leans either way.`),
    };
  }
  const [lean, count] = (Object.entries(tally) as [Verdict, number][]).sort((a, b) => b[1] - a[1])[0];
  const share = count / labelled;
  if (share < LEAN_SHARE) {
    return { labelled, verdicts: tally, lean: null, confidence: 0, summary: `Analysts split on similar situations (${describeTally(tally)}). No lean.` };
  }
  const confidence = Math.round(share * Math.min(1, labelled / 5) * 100) / 100;
  return {
    labelled, verdicts: tally, lean, confidence,
    summary: `Analysts marked ${count} of ${labelled} similar situations ${VERDICT_LABEL[lean]}.`,
  };
}

function describeTally(t: VerdictTally): string {
  return (Object.entries(t) as [Verdict, number][]).filter(([, n]) => n > 0).map(([v, n]) => `${n} ${VERDICT_LABEL[v]}`).join(", ");
}

// ---- campaigns: situations connected by the entities they share ----

export interface Campaign {
  id: string;
  situations: Array<{ id: string; title: string; severity: Severity; status: string; verdict: Verdict | null; last_seen: string }>;
  shared_entities: Array<{ kind: string; value: string; situations: number }>;
  severity: Severity;
  open: number;
  first_seen: string;
  last_seen: string;
}

export interface BashirOverview {
  campaigns: Campaign[];
  recurring_entities: Array<{ kind: string; value: string; situations: number; open: number; verdicts: VerdictTally }>;
  learning: { situations: number; labelled: number; verdicts: VerdictTally; closed_unlabelled: number };
  /** Entities left out of campaign linking because they appear in too many situations. */
  ignored_common_entities: string[];
}

const SEV_RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };
/** An entity in more than this share of situations (and more than 3 of them) is infrastructure,
 * not a lead, so it doesn't link campaigns. */
const COMMON_SHARE = 0.25;

export function overview(situations: OperationalSituation[], verdicts: Map<string, SituationVerdict>): BashirOverview {
  const df = documentFrequency(situations);
  const n = situations.length;
  const common = new Set([...df].filter(([, c]) => c > 3 && c / Math.max(1, n) > COMMON_SHARE).map(([k]) => k));

  // Union-find over situations that share a non-common entity.
  const parent = new Map(situations.map((s) => [s.id, s.id] as const));
  const find = (x: string): string => {
    let r = x;
    while (parent.get(r) !== r) r = parent.get(r)!;
    let c = x;
    while (parent.get(c) !== r) { const next = parent.get(c)!; parent.set(c, r); c = next; }
    return r;
  };
  const firstWith = new Map<string, string>();
  for (const s of situations) {
    for (const k of new Set((s.entities || []).map(entityKey))) {
      if (common.has(k)) continue;
      const seen = firstWith.get(k);
      if (seen) parent.set(find(s.id), find(seen));
      else firstWith.set(k, s.id);
    }
  }
  const groups = new Map<string, OperationalSituation[]>();
  for (const s of situations) {
    const r = find(s.id);
    if (!groups.has(r)) groups.set(r, []);
    groups.get(r)!.push(s);
  }

  const campaigns: Campaign[] = [];
  for (const members of groups.values()) {
    if (members.length < 2) continue;
    const counts = new Map<string, { e: SituationEntity; c: number }>();
    for (const s of members) for (const e of s.entities || []) {
      const k = entityKey(e);
      if (common.has(k)) continue;
      const cur = counts.get(k);
      if (cur) cur.c++; else counts.set(k, { e, c: 1 });
    }
    const sorted = [...members].sort((a, b) => a.first_seen.localeCompare(b.first_seen));
    campaigns.push({
      id: sorted[0].id,
      situations: sorted.map((s) => ({ id: s.id, title: s.title, severity: s.severity, status: s.status, verdict: verdicts.get(s.id)?.verdict ?? null, last_seen: s.last_seen })),
      shared_entities: [...counts.values()].filter((x) => x.c > 1).sort((a, b) => b.c - a.c).slice(0, 8).map((x) => ({ kind: x.e.kind, value: x.e.value, situations: x.c })),
      severity: members.reduce((m, s) => (SEV_RANK[s.severity] > SEV_RANK[m] ? s.severity : m), "low" as Severity),
      open: members.filter((s) => s.status !== "closed").length,
      first_seen: sorted[0].first_seen,
      last_seen: members.map((s) => s.last_seen).sort().pop()!,
    });
  }
  campaigns.sort((a, b) => b.open - a.open || SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.situations.length - a.situations.length);

  const recurring: BashirOverview["recurring_entities"] = [];
  const byKey = new Map<string, { e: SituationEntity; ids: OperationalSituation[] }>();
  for (const s of situations) for (const e of s.entities || []) {
    const k = entityKey(e);
    const cur = byKey.get(k);
    if (cur) { if (!cur.ids.includes(s)) cur.ids.push(s); } else byKey.set(k, { e, ids: [s] });
  }
  for (const { e, ids } of byKey.values()) {
    if (ids.length < 2) continue;
    const t = emptyTally();
    for (const s of ids) { const v = verdicts.get(s.id)?.verdict; if (v) t[v]++; }
    recurring.push({ kind: e.kind, value: e.value, situations: ids.length, open: ids.filter((s) => s.status !== "closed").length, verdicts: t });
  }
  recurring.sort((a, b) => b.open - a.open || b.situations - a.situations);

  const tally = emptyTally();
  let labelled = 0;
  for (const s of situations) { const v = verdicts.get(s.id)?.verdict; if (v) { tally[v]++; labelled++; } }
  const closedUnlabelled = situations.filter((s) => s.status === "closed" && !verdicts.has(s.id)).length;

  return {
    campaigns: campaigns.slice(0, 20),
    recurring_entities: recurring.slice(0, 12),
    learning: { situations: n, labelled, verdicts: tally, closed_unlabelled: closedUnlabelled },
    ignored_common_entities: [...common].slice(0, 10),
  };
}

// ---- hand-offs: Council, the policy gate, and the proposed action ----

/** The flat slice of a report the policy gate sees as `bashir.*`. Policies such as
 * governance.triage.close_false_positive_v1 read `bashir.lean`, `bashir.confidence` and
 * `bashir.labelled`; with no report the fields are absent and those policies fail closed. */
export function gateContext(report: BashirReport): Record<string, unknown> {
  return {
    lean: report.outlook.lean,
    confidence: report.outlook.confidence,
    labelled: report.outlook.labelled,
    verdicts: report.outlook.verdicts,
    precedent_ids: report.precedents.map((p) => p.id),
    intel_matches: report.intel.length,
    intel_actionable: report.intel.filter((f) => f.actionable).length,
  };
}

/** Plain prose for Council: what this team already decided on similar situations. No output-format
 * instruction, for the reason documented on VERDICT_NOT_REQUESTED in council-client.ts. */
export function councilBrief(report: BashirReport): string[] {
  const lines: string[] = [];
  if (report.intel.length) {
    lines.push(`Threat-intel feed matches for this situation's entities:`);
    for (const f of report.intel.slice(0, 8)) {
      lines.push(`- ${f.kind} ${f.value}: ${f.source}${f.family ? ` lists it as ${f.family}` : " lists it"} (${f.indicator_type} ${f.indicator_value}, ${f.threat_level}, confidence ${Math.round(f.confidence * 100)}%${f.last_seen ? `, last seen ${f.last_seen.slice(0, 10)}` : ""}).`);
    }
  }
  if (report.precedents.length === 0 && report.memory.every((m) => m.seen_in === 0)) return lines;
  lines.push(`What this team already decided on similar situations (Bashir recall, from the tenant's own history):`);
  for (const p of report.precedents) {
    lines.push(`- ${p.id} "${p.title}" (${p.severity}, ${p.status}${p.verdict ? `, analyst verdict ${VERDICT_LABEL[p.verdict]}` : ", no verdict"}): ${p.why.join("; ")}.`);
  }
  for (const m of report.memory.filter((x) => x.seen_in > 0)) {
    const v = (Object.entries(m.verdicts) as [Verdict, number][]).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${VERDICT_LABEL[k]}`).join(", ");
    lines.push(`- ${m.kind} ${m.value} appeared in ${m.seen_in} earlier situation${m.seen_in === 1 ? "" : "s"}${v ? ` (${v})` : ""}.`);
  }
  lines.push(`Precedent summary: ${report.outlook.summary} Treat these as context, not proof: say where this situation departs from them.`);
  return lines;
}

export interface Proposal {
  policy_ref: string;
  action: string;
  why: string;
}

/** Category to the response policy that governs it. Deterministic on purpose: the model's prose is
 * never parsed into an action. Situations with no matching policy get no proposal. */
const CATEGORY_POLICY: Array<[RegExp, string, string]> = [
  [/ransom|encrypt/i, "governance.endpoint.isolate_v1", "Isolate the endpoint"],
  [/beacon|c2|cobalt|command.and.control/i, "governance.network.c2_block_v1", "Block the C2 destination"],
  [/brute|password spray|stuffing|failed sign/i, "governance.identity.account_lockout_v1", "Lock the account"],
  [/mailbox|phish|email|invoice/i, "governance.email.quarantine_v1", "Quarantine the message"],
  [/token|impossible travel|oidc|session|identity/i, "governance.identity.auto_isolate_v2", "Revoke the session token"],
];

export function proposeAction(situation: Pick<OperationalSituation, "title" | "category">, report: BashirReport): Proposal | null {
  if (report.outlook.lean === "false_positive") {
    return { policy_ref: "governance.triage.close_false_positive_v1", action: "Close as false positive", why: report.outlook.summary };
  }
  // A C2 server or malware host the feeds name is the clearest case for blocking, whatever the
  // situation's title says.
  const c2 = report.intel.find((f) => f.actionable && (f.kind === "ip" || f.kind === "domain") && !/phish/i.test(f.family ?? ""));
  if (c2) {
    return { policy_ref: "governance.network.c2_block_v1", action: `Block ${c2.value}`, why: `${c2.source} lists ${c2.value} as ${c2.family ?? "malicious"}. The gate checks the triage before anything runs.` };
  }
  const text = `${situation.category} ${situation.title}`;
  for (const [re, policy_ref, action] of CATEGORY_POLICY) {
    if (re.test(text)) {
      return {
        policy_ref, action,
        why: report.outlook.lean === "true_positive" ? `${report.outlook.summary} The gate checks the triage before anything runs.` : "Matches this situation's type. The gate checks the triage before anything runs.",
      };
    }
  }
  return null;
}
