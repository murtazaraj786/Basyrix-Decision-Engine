/**
 * First-party clearnet connector: searches public paste dumps for mentions
 * of each monitored asset (domain, email_domain, company_name, github_org),
 * fetches the raw paste content, and classifies it for secret patterns —
 * same shared classifier as github-secret-scan.ts.
 *
 * A real caveat, stated plainly rather than glossed over: Pastebin's own
 * official "scraping" API (scrape.php / api_scraping.php) requires a paid
 * Pro account with a *static, whitelisted* source IP — fundamentally
 * incompatible with a Cloudflare Worker's dynamic outbound IPs. This
 * connector instead defaults to a free, keyword-searchable paste-dump index
 * (PASTEBIN_SEARCH_API_URL, defaulting to psbdmp.ws's public search API,
 * which indexes Pastebin content without an IP-whitelist requirement) for
 * discovery, then fetches each candidate paste's content from Pastebin's
 * public, unauthenticated /raw/<id> endpoint — which works fine from a
 * Worker. If that free index ever goes away or rate-limits too aggressively,
 * PASTEBIN_SEARCH_API_URL is a Worker secret precisely so it can be pointed
 * at a different keyword-search backend (including a self-hosted proxy with
 * a static IP in front of Pastebin's official Pro API) without a code change.
 */
import type { Env } from "../env";
import { ingestFinding, listAssets, matchAssets, type Asset } from "../threat-intel";
import { buildAIAnalysis, buildRiskFactors, classifyText, redactSecret } from "./secret-patterns";
import type { ConnectorRunSummary } from "./github-secret-scan";

const DEFAULT_SEARCH_API = "https://psbdmp.ws/api/search";
const CORRELATABLE_ASSET_TYPES = ["domain", "email_domain", "company_name", "github_org", "brand"] as const;

interface PasteSearchResult {
  id: string;
}

async function searchPastes(baseUrl: string, term: string): Promise<PasteSearchResult[]> {
  const res = await fetch(`${baseUrl.replace(/\/$/, "")}/${encodeURIComponent(term)}`, {
    headers: { "User-Agent": "basyrix-threatops-connector" },
  });
  if (!res.ok) throw new Error(`Paste search failed: HTTP ${res.status} for term "${term}"`);
  const payload = (await res.json()) as { data?: Array<{ id: string }> };
  return (payload.data ?? []).map((row) => ({ id: row.id }));
}

async function fetchPasteContent(id: string): Promise<string> {
  const res = await fetch(`https://pastebin.com/raw/${encodeURIComponent(id)}`, {
    headers: { "User-Agent": "basyrix-threatops-connector" },
  });
  if (!res.ok) throw new Error(`Failed to fetch paste ${id}: HTTP ${res.status}`);
  return res.text();
}

/** Runs one scan for one tenant: searches paste dumps for each correlatable monitored asset's
 * identifier, fetches candidate pastes, and ingests a finding only when the paste both matches a
 * known secret pattern AND independently correlates against the asset inventory (matchAssets) --
 * two-factor confirmation, since paste search alone is a noisy, unscoped firehose unlike GitHub's
 * `org:` filter. */
export async function runPastebinScan(env: Env, tenantId: string): Promise<ConnectorRunSummary> {
  const summary: ConnectorRunSummary = { connector: "pastebin_scan", tenant_id: tenantId, queries_run: 0, items_seen: 0, findings_created: 0, errors: [] };

  const searchApiUrl = env.PASTEBIN_SEARCH_API_URL ?? DEFAULT_SEARCH_API;
  const assets = await listAssets(env.AUDIT_DB, tenantId);
  const correlatable = assets.filter((a) => (CORRELATABLE_ASSET_TYPES as readonly string[]).includes(a.type));
  const seenPasteIds = new Set<string>();

  for (const asset of correlatable) {
    let results: PasteSearchResult[];
    try {
      results = await searchPastes(searchApiUrl, asset.value);
      summary.queries_run++;
    } catch (error) {
      summary.errors.push(error instanceof Error ? error.message : String(error));
      continue;
    }

    for (const result of results) {
      if (seenPasteIds.has(result.id)) continue; // don't double-ingest a paste matched by two different assets in one run
      seenPasteIds.add(result.id);
      summary.items_seen++;

      let content: string;
      try {
        content = await fetchPasteContent(result.id);
      } catch (error) {
        summary.errors.push(error instanceof Error ? error.message : String(error));
        continue;
      }

      const classified = classifyText(content);
      if (!classified) continue; // mentions the asset but carries no recognizable secret pattern -- not actionable yet

      const matchedAssets = matchAssets(content, assets);
      if (matchedAssets.length === 0) continue; // second factor: the secret-bearing paste must itself correlate, not just the search term

      const sourceLabel = `pastebin.com/${result.id}`;
      const primaryAsset: Asset | null = matchedAssets[0] ?? null;
      await ingestFinding(env.AUDIT_DB, {
        tenant_id: tenantId,
        category: classified.pattern.category === "cloud_credential_leak" ? "cloud_credential_leak" : "paste_site_leak",
        source: { type: "paste_site", name: sourceLabel, collected_at: new Date().toISOString() },
        raw_excerpt: redactSecret(content.slice(0, 300), classified.match),
        ai: buildAIAnalysis(classified.pattern, sourceLabel),
        risk_factors: buildRiskFactors(classified.pattern, primaryAsset),
      });
      summary.findings_created++;
    }
  }

  return summary;
}
