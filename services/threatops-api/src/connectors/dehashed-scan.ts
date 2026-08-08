/**
 * First-party connector: queries DeHashed's breach-search API for each
 * monitored domain/email_domain asset and ingests a redacted finding per
 * matched record. DeHashed is a legitimate, paid, purpose-built breach-data
 * search service (same "buy the data instead of collecting it yourself"
 * category as Have I Been Pwned) — the exact API shape below reflects
 * DeHashed's documented v2 REST API as of this writing (POST /v2/search,
 * `Dehashed-Api-Key` header, JSON `{query, size, page}` body, `entries[]`
 * response). If DeHashed changes their API surface, `DEHASHED_API_BASE_URL`
 * is a Worker secret specifically so the endpoint can be repointed (e.g. at
 * a compatibility shim) without a code change — same pattern as
 * `PASTEBIN_SEARCH_API_URL` in pastebin-scan.ts.
 */
import type { Env } from "../env";
import { ingestFinding, listAssets, type AIAnalysis, type Asset, type RiskFactors } from "../threat-intel";
import type { ConnectorRunSummary } from "./github-secret-scan";

const DEFAULT_BASE_URL = "https://api.dehashed.com/v2/search";
const QUERYABLE_ASSET_TYPES = ["domain", "email_domain"] as const;

interface DeHashedEntry {
  id: string;
  email?: string;
  username?: string;
  password?: string;
  hashed_password?: string;
  ip_address?: string;
  name?: string;
  database_name?: string;
}

interface DeHashedResponse {
  success?: boolean;
  total?: number;
  entries?: DeHashedEntry[];
}

async function queryDehashed(baseUrl: string, apiKey: string, query: string): Promise<DeHashedEntry[]> {
  const res = await fetch(baseUrl, {
    method: "POST",
    headers: { "Dehashed-Api-Key": apiKey, "content-type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ query, size: 50, page: 1 }),
  });
  if (!res.ok) throw new Error(`DeHashed search failed: HTTP ${res.status} for query "${query}"`);
  const payload = (await res.json()) as DeHashedResponse;
  return payload.entries ?? [];
}

function buildAIAnalysis(entry: DeHashedEntry, asset: Asset): AIAnalysis {
  const hasPlaintext = Boolean(entry.password);
  return {
    threat_category: "Breach database credential exposure",
    confidence: 0.85,
    severity: hasPlaintext ? "emergency" : "critical",
    mitre_attack_techniques: ["T1589.001", "T1078"],
    threat_actor: null,
    campaign: entry.database_name ?? null,
    malware_family: null,
    credential_validity_likelihood: hasPlaintext ? 0.7 : 0.5, // breach dumps age; unclear if still in use without a live check
    business_impact: `A credential associated with monitored asset '${asset.value}' was found in a third-party breach database${entry.database_name ? ` ("${entry.database_name}")` : ""}. If reused elsewhere, this enables credential-stuffing against other services.`,
    recommended_actions: [
      "Force a password reset for the affected account if it maps to an active employee/service identity",
      "Check for credential reuse across other systems tied to this identity",
      "Enable MFA on the affected account if not already enforced",
    ],
  };
}

function buildRiskFactors(entry: DeHashedEntry, asset: Asset): RiskFactors {
  const criticalityWeight = { low: 0.3, medium: 0.6, high: 0.9 }[asset.criticality];
  return {
    exposure: 0.8, // in a breach database, not the live open web, but broadly resellable/searchable
    exploitability: entry.password ? 0.8 : 0.4, // plaintext password vs hash-only
    credential_sensitivity: 0.85,
    business_criticality: criticalityWeight,
    attack_surface: 0.5,
    threat_actor_reputation: 0.4, // opportunistic credential-stuffing, not a named actor
    known_exploitation: false,
    recency_days: 0,
  };
}

/** Runs one scan for one tenant across all `domain`/`email_domain` assets. Best-effort per query. */
export async function runDehashedScan(env: Env, tenantId: string): Promise<ConnectorRunSummary> {
  const summary: ConnectorRunSummary = { connector: "dehashed_scan", tenant_id: tenantId, queries_run: 0, items_seen: 0, findings_created: 0, errors: [] };
  if (!env.DEHASHED_API_KEY) {
    summary.errors.push("DEHASHED_API_KEY not configured — connector is a no-op until `wrangler secret put DEHASHED_API_KEY` is run");
    return summary;
  }
  const baseUrl = env.DEHASHED_API_BASE_URL ?? DEFAULT_BASE_URL;

  const assets = await listAssets(env.AUDIT_DB, tenantId);
  const queryable = assets.filter((a) => (QUERYABLE_ASSET_TYPES as readonly string[]).includes(a.type));

  for (const asset of queryable) {
    let entries: DeHashedEntry[];
    try {
      entries = await queryDehashed(baseUrl, env.DEHASHED_API_KEY, `domain:${asset.value}`);
      summary.queries_run++;
    } catch (error) {
      summary.errors.push(error instanceof Error ? error.message : String(error));
      continue;
    }
    summary.items_seen += entries.length;

    for (const entry of entries) {
      const identity = entry.email ?? entry.username ?? entry.id;
      await ingestFinding(env.AUDIT_DB, {
        tenant_id: tenantId,
        category: "credential_leak",
        source: { type: "breach_repository", name: `dehashed:${entry.database_name ?? "unknown_source"}`, collected_at: new Date().toISOString() },
        raw_excerpt: `${identity ?? "(no identifier)"} — password field ${entry.password ? "present (redacted)" : entry.hashed_password ? "hashed only" : "not present"}`,
        ai: buildAIAnalysis(entry, asset),
        risk_factors: buildRiskFactors(entry, asset),
      });
      summary.findings_created++;
    }
  }

  return summary;
}
