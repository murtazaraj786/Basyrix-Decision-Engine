/**
 * First-party clearnet connector: polls GitHub's public code search API for
 * secret-pattern matches scoped to each monitored `github_org` asset, and
 * ingests a redacted finding for anything our own regex confirms (GitHub's
 * search is fuzzy full-text, not a secret scanner, so every hit is
 * re-checked locally before it's trusted). Fully legal, fully automated —
 * see spec/03-threatops-engine.md §4 for why this (not a Tor/Telegram
 * crawler) is the first connector built.
 */
import type { Env } from "../env";
import { ingestFinding, listAssets, type Asset } from "../threat-intel";
import { buildAIAnalysis, buildRiskFactors, classifyText, redactSecret, SECRET_PATTERNS } from "./secret-patterns";

interface GitHubCodeSearchItem {
  path: string;
  html_url: string;
  repository: { full_name: string };
  text_matches?: Array<{ fragment: string }>;
}

interface GitHubCodeSearchResponse {
  items?: GitHubCodeSearchItem[];
}

export interface ConnectorRunSummary {
  connector: string;
  tenant_id: string;
  queries_run: number;
  items_seen: number;
  findings_created: number;
  errors: string[];
}

async function searchGitHubCode(token: string, query: string): Promise<GitHubCodeSearchItem[]> {
  const res = await fetch(`https://api.github.com/search/code?q=${encodeURIComponent(query)}&per_page=20`, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github.text-match+json",
      "User-Agent": "basyrix-threatops-connector",
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });
  if (!res.ok) {
    throw new Error(`GitHub code search failed: HTTP ${res.status} for query "${query}"`);
  }
  const payload = (await res.json()) as GitHubCodeSearchResponse;
  return payload.items ?? [];
}

/** Runs one scan for one tenant across all their `github_org` assets and all known secret patterns.
 * Best-effort per query: one failing query (rate limit, org rename, etc.) does not abort the run. */
export async function runGithubSecretScan(env: Env, tenantId: string): Promise<ConnectorRunSummary> {
  const summary: ConnectorRunSummary = { connector: "github_secret_scan", tenant_id: tenantId, queries_run: 0, items_seen: 0, findings_created: 0, errors: [] };
  if (!env.GITHUB_TOKEN) {
    summary.errors.push("GITHUB_TOKEN not configured — connector is a no-op until `wrangler secret put GITHUB_TOKEN` is run");
    return summary;
  }

  const assets = await listAssets(env.AUDIT_DB, tenantId);
  const githubOrgAssets = assets.filter((a) => a.type === "github_org");
  const assetById = new Map<string, Asset>(assets.map((a) => [a.id, a]));

  for (const orgAsset of githubOrgAssets) {
    for (const pattern of SECRET_PATTERNS) {
      let items: GitHubCodeSearchItem[];
      try {
        items = await searchGitHubCode(env.GITHUB_TOKEN, `org:${orgAsset.value} "${pattern.id === "aws_access_key_id" ? "AKIA" : pattern.name}"`);
        summary.queries_run++;
      } catch (error) {
        summary.errors.push(error instanceof Error ? error.message : String(error));
        continue;
      }
      summary.items_seen += items.length;

      for (const item of items) {
        const fragment = item.text_matches?.[0]?.fragment ?? "";
        const classified = classifyText(fragment);
        // Trust our own regex over GitHub's fuzzy full-text match before ever ingesting.
        if (!classified || classified.pattern.id !== pattern.id) continue;

        const sourceLabel = `${item.repository.full_name}/${item.path}`;
        await ingestFinding(env.AUDIT_DB, {
          tenant_id: tenantId,
          category: classified.pattern.category,
          source: { type: "public_github", name: sourceLabel, collected_at: new Date().toISOString() },
          raw_excerpt: redactSecret(fragment.slice(0, 300), classified.match),
          ai: buildAIAnalysis(classified.pattern, sourceLabel),
          risk_factors: buildRiskFactors(classified.pattern, assetById.get(orgAsset.id) ?? null),
        });
        summary.findings_created++;
      }
    }
  }

  return summary;
}
