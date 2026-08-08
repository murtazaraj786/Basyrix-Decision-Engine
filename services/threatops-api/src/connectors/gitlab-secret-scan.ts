/**
 * First-party connector: searches GitLab's public code (blob) search API for
 * secret-pattern matches. Unlike github-secret-scan.ts, there's no
 * `gitlab_org`-shaped asset in threat-intel.ts's ASSET_TYPES, so this
 * searches by `domain`/`company_name`/`github_org` asset values combined
 * with each pattern's keyword instead of an org-scoped filter — broader and
 * noisier than GitHub's `org:` search, which is why (like pastebin-scan.ts)
 * every hit is required to independently correlate against the asset
 * inventory before ingestion, not just match a secret pattern.
 *
 * GitLab.com's global blob search (`scope=blobs`) requires "advanced search"
 * to be available for the query and, in practice, is more reliable
 * authenticated — `GITLAB_TOKEN` (a PAT with `read_api` scope) is required;
 * this connector is a documented no-op without it, same as GITHUB_TOKEN.
 */
import type { Env } from "../env";
import { ingestFinding, listAssets, matchAssets, type Asset } from "../threat-intel";
import { buildAIAnalysis, buildRiskFactors, classifyText, redactSecret, SECRET_PATTERNS } from "./secret-patterns";
import type { ConnectorRunSummary } from "./github-secret-scan";

const DEFAULT_BASE_URL = "https://gitlab.com/api/v4/search";
const SEARCHABLE_ASSET_TYPES = ["domain", "company_name", "github_org"] as const;

interface GitLabBlobResult {
  basename: string;
  data: string;
  path: string;
  filename: string;
  project_id: number;
  ref: string;
}

async function searchGitLabBlobs(baseUrl: string, token: string, query: string): Promise<GitLabBlobResult[]> {
  const res = await fetch(`${baseUrl}?scope=blobs&search=${encodeURIComponent(query)}`, {
    headers: { "PRIVATE-TOKEN": token, Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`GitLab blob search failed: HTTP ${res.status} for query "${query}"`);
  const payload = (await res.json()) as GitLabBlobResult[];
  return Array.isArray(payload) ? payload : [];
}

/** Runs one scan for one tenant across all searchable assets and all known secret patterns.
 * Best-effort per query; requires both a pattern match and an asset correlation before ingesting. */
export async function runGitlabSecretScan(env: Env, tenantId: string): Promise<ConnectorRunSummary> {
  const summary: ConnectorRunSummary = { connector: "gitlab_secret_scan", tenant_id: tenantId, queries_run: 0, items_seen: 0, findings_created: 0, errors: [] };
  if (!env.GITLAB_TOKEN) {
    summary.errors.push("GITLAB_TOKEN not configured — connector is a no-op until `wrangler secret put GITLAB_TOKEN` is run");
    return summary;
  }
  const baseUrl = env.GITLAB_API_BASE_URL ?? DEFAULT_BASE_URL;

  const assets = await listAssets(env.AUDIT_DB, tenantId);
  const searchable = assets.filter((a) => (SEARCHABLE_ASSET_TYPES as readonly string[]).includes(a.type));
  const seen = new Set<string>();

  for (const asset of searchable) {
    for (const pattern of SECRET_PATTERNS.slice(0, 3)) {
      // Limit to the highest-signal patterns (AWS key, private key, GitHub PAT) to keep query volume
      // reasonable against a global, unscoped search -- the full pattern list is used by
      // github-secret-scan.ts, where the org: filter makes broader coverage cheap.
      let results: GitLabBlobResult[];
      try {
        results = await searchGitLabBlobs(baseUrl, env.GITLAB_TOKEN, `${asset.value} ${pattern.name}`);
        summary.queries_run++;
      } catch (error) {
        summary.errors.push(error instanceof Error ? error.message : String(error));
        continue;
      }
      summary.items_seen += results.length;

      for (const result of results) {
        const dedupeKey = `${result.project_id}:${result.path}:${result.ref}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);

        const classified = classifyText(result.data);
        if (!classified) continue;
        const matchedAssets = matchAssets(result.data, assets);
        if (matchedAssets.length === 0) continue;

        const primaryAsset: Asset | null = matchedAssets[0] ?? null;
        const sourceLabel = `gitlab.com/project-${result.project_id}/${result.path}`;
        await ingestFinding(env.AUDIT_DB, {
          tenant_id: tenantId,
          category: classified.pattern.category,
          source: { type: "public_gitlab", name: sourceLabel, collected_at: new Date().toISOString() },
          raw_excerpt: redactSecret(result.data.slice(0, 300), classified.match),
          ai: buildAIAnalysis(classified.pattern, sourceLabel),
          risk_factors: buildRiskFactors(classified.pattern, primaryAsset),
        });
        summary.findings_created++;
      }
    }
  }

  return summary;
}
