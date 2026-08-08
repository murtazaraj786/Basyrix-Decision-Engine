/**
 * First-party connector: queries LeakCheck's breach-search API per monitored
 * `employee_email` asset. Defaults to LeakCheck's free public lookup
 * endpoint (no key required, email-scoped, returns source names only, no
 * raw credential material) — a genuinely no-config-needed path, unlike
 * DeHashed. If `LEAKCHECK_API_KEY` is set, upgrades to LeakCheck's
 * authenticated v2 query API for fuller results. As with dehashed-scan.ts,
 * the exact response shape below reflects LeakCheck's documented API as of
 * this writing; `LEAKCHECK_API_BASE_URL` overrides the base URL if that
 * changes.
 */
import type { Env } from "../env";
import { ingestFinding, listAssets, type AIAnalysis, type Asset, type RiskFactors } from "../threat-intel";
import type { ConnectorRunSummary } from "./github-secret-scan";

const DEFAULT_PUBLIC_BASE_URL = "https://leakcheck.io/api/public";
const DEFAULT_V2_BASE_URL = "https://leakcheck.io/api/v2/query";

interface LeakCheckSource {
  name: string;
  date?: string;
}

interface LeakCheckResponse {
  success?: boolean;
  found?: number;
  fields?: string[];
  sources?: LeakCheckSource[];
}

async function queryLeakCheck(env: Env, email: string): Promise<LeakCheckResponse> {
  if (env.LEAKCHECK_API_KEY) {
    const baseUrl = env.LEAKCHECK_API_BASE_URL ?? DEFAULT_V2_BASE_URL;
    const res = await fetch(`${baseUrl.replace(/\/$/, "")}/${encodeURIComponent(email)}?type=email`, {
      headers: { "X-API-Key": env.LEAKCHECK_API_KEY, Accept: "application/json" },
    });
    if (!res.ok) throw new Error(`LeakCheck v2 query failed: HTTP ${res.status} for "${email}"`);
    return (await res.json()) as LeakCheckResponse;
  }
  const baseUrl = env.LEAKCHECK_API_BASE_URL ?? DEFAULT_PUBLIC_BASE_URL;
  const res = await fetch(`${baseUrl.replace(/\/$/, "")}?check=${encodeURIComponent(email)}`, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`LeakCheck public lookup failed: HTTP ${res.status} for "${email}"`);
  return (await res.json()) as LeakCheckResponse;
}

function buildAIAnalysis(email: string, response: LeakCheckResponse): AIAnalysis {
  const sourceNames = (response.sources ?? []).map((s) => s.name).join(", ") || "unspecified source(s)";
  return {
    threat_category: "Breach database credential exposure",
    confidence: 0.8,
    severity: "high",
    mitre_attack_techniques: ["T1589.001", "T1078"],
    threat_actor: null,
    campaign: null,
    malware_family: null,
    credential_validity_likelihood: 0.4, // aggregate breach index, no live validity signal
    business_impact: `${email} appears in ${response.found ?? "one or more"} known breach(es) (${sourceNames}). Risk depends on whether the exposed credential was reused elsewhere.`,
    recommended_actions: [
      "Confirm whether the account is still active and, if so, force a credential rotation",
      "Check for password reuse across other company systems",
      "Enable MFA if not already enforced for this identity",
    ],
  };
}

function buildRiskFactors(asset: Asset): RiskFactors {
  const criticalityWeight = { low: 0.3, medium: 0.6, high: 0.9 }[asset.criticality];
  return {
    exposure: 0.75,
    exploitability: 0.5,
    credential_sensitivity: 0.75,
    business_criticality: criticalityWeight,
    attack_surface: 0.5,
    threat_actor_reputation: 0.4,
    known_exploitation: false,
    recency_days: 0,
  };
}

/** Runs one scan for one tenant across all `employee_email` assets. Best-effort per query. */
export async function runLeakCheckScan(env: Env, tenantId: string): Promise<ConnectorRunSummary> {
  const summary: ConnectorRunSummary = { connector: "leakcheck_scan", tenant_id: tenantId, queries_run: 0, items_seen: 0, findings_created: 0, errors: [] };
  const assets = await listAssets(env.AUDIT_DB, tenantId);
  const employeeEmails = assets.filter((a) => a.type === "employee_email");

  for (const asset of employeeEmails) {
    let response: LeakCheckResponse;
    try {
      response = await queryLeakCheck(env, asset.value);
      summary.queries_run++;
    } catch (error) {
      summary.errors.push(error instanceof Error ? error.message : String(error));
      continue;
    }
    if (!response.success || !response.found) continue;
    summary.items_seen++;

    await ingestFinding(env.AUDIT_DB, {
      tenant_id: tenantId,
      category: "credential_leak",
      source: { type: "breach_repository", name: `leakcheck:${(response.sources ?? []).map((s) => s.name).join("+") || "unknown"}`, collected_at: new Date().toISOString() },
      raw_excerpt: `${asset.value} — found in ${response.found} breach(es): ${(response.sources ?? []).map((s) => s.name).join(", ")}`,
      ai: buildAIAnalysis(asset.value, response),
      risk_factors: buildRiskFactors(asset),
    });
    summary.findings_created++;
  }

  return summary;
}
