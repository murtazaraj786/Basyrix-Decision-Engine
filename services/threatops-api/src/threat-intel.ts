/**
 * ThreatOps-specific domain model: customer asset inventory, ingested threat-intel
 * findings, asset correlation, and the risk-scoring engine. This sits alongside
 * engine.ts (the shared DSL compiler/gate/audit machinery, identical in shape to
 * the other five engine services) rather than inside it, because asset inventory
 * and risk scoring aren't part of the trigger->reason->gate->action->audit shape --
 * they're what feeds a finding into that shape as a `trigger_event` in the first
 * place. See spec/03-threatops-engine.md for the full pipeline this implements a
 * slice of, and README.md for which parts of the wider ThreatOps ask (dark web
 * crawlers, IOC enrichment, multi-tenant RBAC, dashboards) are out of scope here.
 */

// ---- Asset inventory -------------------------------------------------------

export const ASSET_TYPES = [
  "company_name",
  "domain",
  "subdomain",
  "email_domain",
  "executive_name",
  "employee_email",
  "azure_tenant",
  "aws_account",
  "gcp_org",
  "ip_range",
  "asn",
  "hostname",
  "brand",
  "product",
  "mobile_app",
  "github_org",
] as const;
export type AssetType = (typeof ASSET_TYPES)[number];

export const ASSET_CRITICALITY = ["low", "medium", "high"] as const;
export type AssetCriticality = (typeof ASSET_CRITICALITY)[number];

export interface Asset {
  id: string;
  tenant_id: string;
  type: AssetType;
  value: string;
  criticality: AssetCriticality;
  tags: string[];
  added_at: string;
}

// ---- Watchlist (reputation protection) --------------------------------------

/**
 * A watchlist term is deliberately separate from an Asset: assets are structured
 * identifiers used for the stricter, two-factor-confirmed credential/access
 * correlation connectors require (github-secret-scan.ts, pastebin-scan.ts); a
 * watchlist term is "tell me any time this word/phrase shows up anywhere",
 * used by reputation-protection connectors (security-blog-rss.ts) where the
 * bar for surfacing a finding is lower -- a brand mention or exec name showing
 * up in a security blog or forum discussion is itself the signal, not proof of
 * a credential leak, so it doesn't need the same corroboration.
 */
export interface WatchlistTerm {
  id: string;
  tenant_id: string;
  term: string;
  notes: string | null;
  added_at: string;
}

const WATCHLIST_SCHEMA = `CREATE TABLE IF NOT EXISTS watchlist (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, term TEXT NOT NULL, notes TEXT, added_at TEXT NOT NULL)`;

export async function createWatchlistTerm(
  db: D1Database,
  input: { tenant_id: string; term: string; notes?: string | null }
): Promise<WatchlistTerm> {
  await ensureThreatSchema(db);
  const entry: WatchlistTerm = {
    id: crypto.randomUUID(),
    tenant_id: input.tenant_id,
    term: input.term,
    notes: input.notes ?? null,
    added_at: new Date().toISOString(),
  };
  await db
    .prepare("INSERT INTO watchlist (id, tenant_id, term, notes, added_at) VALUES (?, ?, ?, ?, ?)")
    .bind(entry.id, entry.tenant_id, entry.term, entry.notes, entry.added_at)
    .run();
  return entry;
}

function rowToWatchlistTerm(row: Record<string, unknown>): WatchlistTerm {
  return {
    id: String(row.id),
    tenant_id: String(row.tenant_id),
    term: String(row.term),
    notes: row.notes === null || row.notes === undefined ? null : String(row.notes),
    added_at: String(row.added_at),
  };
}

export async function listWatchlistTerms(db: D1Database, tenantId?: string): Promise<WatchlistTerm[]> {
  await ensureThreatSchema(db);
  const { results } = tenantId
    ? await db.prepare("SELECT * FROM watchlist WHERE tenant_id = ? ORDER BY added_at ASC").bind(tenantId).all<Record<string, unknown>>()
    : await db.prepare("SELECT * FROM watchlist ORDER BY added_at ASC").all<Record<string, unknown>>();
  return results.map(rowToWatchlistTerm);
}

export async function deleteWatchlistTerm(db: D1Database, id: string): Promise<boolean> {
  await ensureThreatSchema(db);
  const { results } = await db.prepare("SELECT * FROM watchlist WHERE id = ?").bind(id).all<Record<string, unknown>>();
  if (results.length === 0) return false;
  await db.prepare("DELETE FROM watchlist WHERE id = ?").bind(id).run();
  return true;
}

/** Same naive substring-match tier as matchAssets(), kept as a separate function (rather than
 * merging watchlist terms into the asset list) so callers can apply different confirmation
 * policies to each -- see the WatchlistTerm doc comment above for why that distinction matters. */
export function matchWatchlist(text: string, terms: WatchlistTerm[]): WatchlistTerm[] {
  const haystack = text.toLowerCase();
  return terms.filter((entry) => {
    const needle = entry.term.toLowerCase().trim();
    return needle.length > 0 && haystack.includes(needle);
  });
}

// ---- Findings ---------------------------------------------------------------

export const FINDING_CATEGORIES = [
  "credential_leak",
  "cloud_credential_leak",
  "ransomware_listing",
  "iab_listing",
  "dark_web_mention",
  "paste_site_leak",
  "breach_repository",
  "malware_c2",
  "executive_impersonation",
] as const;
export type FindingCategory = (typeof FINDING_CATEGORIES)[number];

/**
 * Every source type the wider ThreatOps ask names. `licensed_ti_feed` is the
 * intended default collection path for the Tor/Telegram/Discord surface: real
 * ThreatOps platforms buy vetted dark-web coverage from vendors (Flashpoint,
 * Recorded Future, KELA, SpyCloud and similar) rather than run their own Tor
 * scrapers against marketplaces and leak sites, for the same reason soc-monitor
 * pulls URLhaus/ThreatFox as feeds instead of re-implementing malware collection --
 * see spec/03-threatops-engine.md's "Collection strategy" section for why. The
 * per-surface source types below are retained so a finding can record exactly
 * where its vendor feed (or, for the always-legal surface, a first-party
 * connector) says it came from.
 */
export const SOURCE_TYPES = [
  "tor_forum",
  "tor_marketplace",
  "tor_leak_site",
  "hidden_wiki",
  "telegram_channel",
  "discord_server",
  "paste_site",
  "breach_repository",
  "public_github",
  "public_gitlab",
  "codeberg",
  "stack_overflow",
  "security_blog",
  "ransomware_leak_site",
  "licensed_ti_feed",
] as const;
export type SourceType = (typeof SOURCE_TYPES)[number];

export interface FindingSource {
  type: SourceType;
  name: string;
  collected_at: string;
}

/** The AI Threat Classification output shape (section 7 of the ThreatOps spec) -- produced
 * upstream by a `reason` node or an external classifier before a finding is ingested here. */
export interface AIAnalysis {
  threat_category: string;
  confidence: number;
  severity: SeverityTier;
  mitre_attack_techniques: string[];
  threat_actor: string | null;
  campaign: string | null;
  malware_family: string | null;
  credential_validity_likelihood: number | null;
  business_impact: string;
  recommended_actions: string[];
}

export const SEVERITY_TIERS = ["low", "medium", "high", "critical", "emergency"] as const;
export type SeverityTier = (typeof SEVERITY_TIERS)[number];

export interface RiskScore {
  score: number; // 0-100
  tier: SeverityTier;
  factors: RiskFactors;
}

/** Inputs to scoreRisk(), each normalized 0-1 except the two noted. Mirrors the
 * "Risk Scoring" factor list from the spec (exposure, exploitability, credential
 * sensitivity, business criticality, attack surface, threat actor reputation,
 * known exploitation, recency); "customer environment" is represented by which
 * assets matched and their `criticality`, folded into business_criticality by
 * the caller rather than passed separately. */
export interface RiskFactors {
  exposure: number;
  exploitability: number;
  credential_sensitivity: number;
  business_criticality: number;
  attack_surface: number;
  threat_actor_reputation: number;
  known_exploitation: boolean;
  recency_days: number;
}

/**
 * Weighted risk score, 0-100. Weights sum to 95 from the six continuous factors,
 * plus up to 5 more from recency decay (linear falloff to 0 over 30 days) and a
 * flat +5 if `known_exploitation` is true (e.g. the leaked service has a KEV-listed
 * CVE) -- so a maximally severe, actively-exploited, same-day finding tops out at
 * 100. Tier thresholds below turn that into the five-tier Low..Emergency scale the
 * spec asks for; "Emergency" is reserved for the top decile on purpose, so it stays
 * a genuine page-the-oncall signal rather than a routine label.
 */
export function scoreRisk(factors: RiskFactors): RiskScore {
  const clamp01 = (n: number) => Math.max(0, Math.min(1, n));
  const recencyFactor = clamp01(1 - factors.recency_days / 30);

  const raw =
    clamp01(factors.exposure) * 20 +
    clamp01(factors.exploitability) * 15 +
    clamp01(factors.credential_sensitivity) * 15 +
    clamp01(factors.business_criticality) * 20 +
    clamp01(factors.attack_surface) * 10 +
    clamp01(factors.threat_actor_reputation) * 10 +
    recencyFactor * 5 +
    (factors.known_exploitation ? 5 : 0);

  const score = Math.round(Math.max(0, Math.min(100, raw)));
  const tier: SeverityTier = score >= 90 ? "emergency" : score >= 75 ? "critical" : score >= 55 ? "high" : score >= 30 ? "medium" : "low";
  return { score, tier, factors };
}

export interface Finding {
  id: string;
  tenant_id: string;
  category: FindingCategory;
  source: FindingSource;
  raw_excerpt: string | null;
  matched_assets: string[]; // Asset ids
  ai: AIAnalysis;
  risk: RiskScore;
  status: "new" | "triaged" | "actioned" | "dismissed";
  created_at: string;
  /** The workflow this category authorizes a response through, if any -- see CATEGORY_WORKFLOW_MAP.
   * Findings never auto-trigger a run; this only tells the caller (SOC analyst or orchestrator)
   * which gated workflow applies, consistent with this codebase's fail-closed, human-in-the-loop
   * posture (nothing here bypasses a policy gate). */
  recommended_workflow_id: string | null;
}

/** Maps a finding category to the seeded workflow (see data.ts) that authorizes a response to it. */
export const CATEGORY_WORKFLOW_MAP: Partial<Record<FindingCategory, string>> = {
  credential_leak: "wf-001",
  ransomware_listing: "wf-002",
  iab_listing: "wf-003",
  cloud_credential_leak: "wf-004",
};

/**
 * Naive MVP correlation: case-insensitive substring match of each asset's value
 * against the finding's free text (source name + raw excerpt). This is the AI
 * Correlation Engine's simplest tier -- exact/substring identifier matching --
 * not entity resolution or fuzzy matching against structured telemetry (SIEM/EDR/
 * IdP/cloud logs); see spec/03-threatops-engine.md's Correlation Engine section
 * for the fuller design (impossible-travel style multi-hop correlation) this is a
 * deliberately small slice of.
 */
export function matchAssets(text: string, assets: Asset[]): Asset[] {
  const haystack = text.toLowerCase();
  return assets.filter((asset) => {
    const needle = asset.value.toLowerCase().trim();
    if (!needle) return false;
    return haystack.includes(needle);
  });
}

// ---- D1 persistence -----------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const ASSETS_SCHEMA = `CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
  criticality TEXT NOT NULL, tags TEXT NOT NULL, added_at TEXT NOT NULL)`;

const FINDINGS_SCHEMA = `CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL,
  raw_excerpt TEXT, matched_assets TEXT NOT NULL, ai TEXT NOT NULL, risk TEXT NOT NULL,
  status TEXT NOT NULL, created_at TEXT NOT NULL, recommended_workflow_id TEXT)`;

let threatSchemaReady = false;
async function ensureThreatSchema(db: D1Database): Promise<void> {
  if (threatSchemaReady) return;
  await db.prepare(ASSETS_SCHEMA).run();
  await db.prepare(FINDINGS_SCHEMA).run();
  await db.prepare(WATCHLIST_SCHEMA).run();
  threatSchemaReady = true;
}

export async function createAsset(
  db: D1Database,
  input: { tenant_id: string; type: AssetType; value: string; criticality: AssetCriticality; tags?: string[] }
): Promise<Asset> {
  await ensureThreatSchema(db);
  const asset: Asset = {
    id: crypto.randomUUID(),
    tenant_id: input.tenant_id,
    type: input.type,
    value: input.value,
    criticality: input.criticality,
    tags: input.tags ?? [],
    added_at: new Date().toISOString(),
  };
  await db
    .prepare("INSERT INTO assets (id, tenant_id, type, value, criticality, tags, added_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(asset.id, asset.tenant_id, asset.type, asset.value, asset.criticality, JSON.stringify(asset.tags), asset.added_at)
    .run();
  return asset;
}

function rowToAsset(row: Record<string, unknown>): Asset {
  return {
    id: String(row.id),
    tenant_id: String(row.tenant_id),
    type: row.type as AssetType,
    value: String(row.value),
    criticality: row.criticality as AssetCriticality,
    tags: JSON.parse(String(row.tags)),
    added_at: String(row.added_at),
  };
}

export async function listAssets(db: D1Database, tenantId?: string): Promise<Asset[]> {
  await ensureThreatSchema(db);
  const { results } = tenantId
    ? await db.prepare("SELECT * FROM assets WHERE tenant_id = ? ORDER BY added_at ASC").bind(tenantId).all<Record<string, unknown>>()
    : await db.prepare("SELECT * FROM assets ORDER BY added_at ASC").all<Record<string, unknown>>();
  return results.map(rowToAsset);
}

export async function getAsset(db: D1Database, id: string): Promise<Asset | null> {
  await ensureThreatSchema(db);
  const row = await db.prepare("SELECT * FROM assets WHERE id = ?").bind(id).first<Record<string, unknown>>();
  return row ? rowToAsset(row) : null;
}

export async function deleteAsset(db: D1Database, id: string): Promise<boolean> {
  await ensureThreatSchema(db);
  const existing = await getAsset(db, id);
  if (!existing) return false;
  await db.prepare("DELETE FROM assets WHERE id = ?").bind(id).run();
  return true;
}

function rowToFinding(row: Record<string, unknown>): Finding {
  return {
    id: String(row.id),
    tenant_id: String(row.tenant_id),
    category: row.category as FindingCategory,
    source: JSON.parse(String(row.source)),
    raw_excerpt: row.raw_excerpt === null ? null : String(row.raw_excerpt),
    matched_assets: JSON.parse(String(row.matched_assets)),
    ai: JSON.parse(String(row.ai)),
    risk: JSON.parse(String(row.risk)),
    status: row.status as Finding["status"],
    created_at: String(row.created_at),
    recommended_workflow_id: row.recommended_workflow_id === null ? null : String(row.recommended_workflow_id),
  };
}

/** Ingests a finding: correlates it against the tenant's asset inventory, computes
 * its risk score from the supplied factors, and persists it. Mirrors the pipeline's
 * "Normalizer -> Threat Intelligence Store" + "Correlation Engine" + "Risk Engine"
 * stages in one call for the MVP; `ai` is expected to already be populated by an
 * upstream classifier (a `reason` node, or an external one) -- this function does
 * not itself call an LLM, matching engine.ts's separation of reasoning from storage. */
export async function ingestFinding(
  db: D1Database,
  input: {
    tenant_id: string;
    category: FindingCategory;
    source: FindingSource;
    raw_excerpt?: string | null;
    ai: AIAnalysis;
    risk_factors: RiskFactors;
  }
): Promise<Finding> {
  await ensureThreatSchema(db);
  const assets = await listAssets(db, input.tenant_id);
  const correlationText = `${input.source.name} ${input.raw_excerpt ?? ""}`;
  const matched = matchAssets(correlationText, assets);
  const risk = scoreRisk(input.risk_factors);

  const finding: Finding = {
    id: crypto.randomUUID(),
    tenant_id: input.tenant_id,
    category: input.category,
    source: input.source,
    raw_excerpt: input.raw_excerpt ?? null,
    matched_assets: matched.map((a) => a.id),
    ai: input.ai,
    risk,
    status: "new",
    created_at: new Date().toISOString(),
    recommended_workflow_id: CATEGORY_WORKFLOW_MAP[input.category] ?? null,
  };

  await db
    .prepare(
      `INSERT INTO findings
       (id, tenant_id, category, source, raw_excerpt, matched_assets, ai, risk, status, created_at, recommended_workflow_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      finding.id,
      finding.tenant_id,
      finding.category,
      JSON.stringify(finding.source),
      finding.raw_excerpt,
      JSON.stringify(finding.matched_assets),
      JSON.stringify(finding.ai),
      JSON.stringify(finding.risk),
      finding.status,
      finding.created_at,
      finding.recommended_workflow_id
    )
    .run();

  return finding;
}

export async function listFindings(
  db: D1Database,
  filters: { tenant_id?: string; category?: FindingCategory; tier?: SeverityTier } = {}
): Promise<Finding[]> {
  await ensureThreatSchema(db);
  const { results } = await db.prepare("SELECT * FROM findings ORDER BY created_at DESC LIMIT 1000").all<Record<string, unknown>>();
  let findings = results.map(rowToFinding);
  if (filters.tenant_id) findings = findings.filter((f) => f.tenant_id === filters.tenant_id);
  if (filters.category) findings = findings.filter((f) => f.category === filters.category);
  if (filters.tier) findings = findings.filter((f) => f.risk.tier === filters.tier);
  return findings;
}

export async function getFinding(db: D1Database, id: string): Promise<Finding | null> {
  await ensureThreatSchema(db);
  const row = await db.prepare("SELECT * FROM findings WHERE id = ?").bind(id).first<Record<string, unknown>>();
  return row ? rowToFinding(row) : null;
}

/** Aggregate counts by severity tier — the numerator source for the Executive Risk
 * and Threat Overview dashboard tiles described in the spec (dashboards themselves
 * are not implemented here, see README.md). */
export async function riskSummary(db: D1Database, tenantId?: string): Promise<Record<SeverityTier, number>> {
  const findings = await listFindings(db, { tenant_id: tenantId });
  const summary: Record<SeverityTier, number> = { low: 0, medium: 0, high: 0, critical: 0, emergency: 0 };
  for (const finding of findings) summary[finding.risk.tier]++;
  return summary;
}

export function isValidAssetType(value: unknown): value is AssetType {
  return typeof value === "string" && (ASSET_TYPES as readonly string[]).includes(value);
}

export function isValidFindingCategory(value: unknown): value is FindingCategory {
  return typeof value === "string" && (FINDING_CATEGORIES as readonly string[]).includes(value);
}

export function isRecordInput(value: unknown): value is Record<string, unknown> {
  return isRecord(value);
}
