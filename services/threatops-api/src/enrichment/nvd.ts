/**
 * NVD (National Vulnerability Database) CVE lookup enrichment. Public API,
 * rate-limited to 5 requests/30s unenriched, 50/30s with an `NVD_API_KEY`
 * (free to request from NVD) sent as the `apiKey` header — this module works
 * either way, just slower without a key.
 */
import type { Env } from "../env";

const NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";

interface NvdCveResponse {
  vulnerabilities?: Array<{
    cve: {
      id: string;
      descriptions?: Array<{ lang: string; value: string }>;
      metrics?: {
        cvssMetricV31?: Array<{ cvssData: { baseScore: number; baseSeverity: string } }>;
        cvssMetricV30?: Array<{ cvssData: { baseScore: number; baseSeverity: string } }>;
        cvssMetricV2?: Array<{ cvssData: { baseScore: number }; baseSeverity?: string }>;
      };
    };
  }>;
}

export interface NvdCveSummary {
  cve_id: string;
  description: string;
  cvss_base_score: number | null;
  cvss_base_severity: string | null;
}

export async function lookupCve(cveId: string, env: Pick<Env, "NVD_API_KEY">): Promise<NvdCveSummary | null> {
  const res = await fetch(`${NVD_BASE_URL}?cveId=${encodeURIComponent(cveId)}`, {
    headers: { Accept: "application/json", ...(env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {}) },
  });
  if (!res.ok) throw new Error(`NVD lookup failed: HTTP ${res.status} for ${cveId}`);
  const payload = (await res.json()) as NvdCveResponse;
  const entry = payload.vulnerabilities?.[0]?.cve;
  if (!entry) return null;

  const metrics = entry.metrics ?? {};
  const cvss = metrics.cvssMetricV31?.[0]?.cvssData ?? metrics.cvssMetricV30?.[0]?.cvssData ?? null;
  const description = entry.descriptions?.find((d) => d.lang === "en")?.value ?? entry.descriptions?.[0]?.value ?? "";

  return {
    cve_id: entry.id,
    description,
    cvss_base_score: cvss?.baseScore ?? null,
    cvss_base_severity: cvss?.baseSeverity ?? null,
  };
}
