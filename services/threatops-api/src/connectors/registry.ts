import type { Env } from "../env";
import type { ConnectorRunSummary } from "./github-secret-scan";
import { runGithubSecretScan } from "./github-secret-scan";
import { runPastebinScan } from "./pastebin-scan";
import { runDehashedScan } from "./dehashed-scan";
import { runLeakCheckScan } from "./leakcheck-scan";
import { runGitlabSecretScan } from "./gitlab-secret-scan";
import { runSecurityBlogRss } from "./security-blog-rss";

export interface Connector {
  id: string;
  name: string;
  run: (env: Env, tenantId: string) => Promise<ConnectorRunSummary>;
}

/**
 * Every registered first-party connector. Adding another clearnet source (a
 * security-blog RSS poller, Stack Overflow's public API, a breach-repository
 * index, GitLab/Codeberg equivalents of github-secret-scan.ts) means adding
 * one file exporting a `run(env, tenantId)` shaped like the two below, and
 * one entry here — nothing in index.ts or the scheduled handler needs to
 * change to pick it up. This is deliberately the extension point for
 * "clearnet in general": each new source is additive, same shape, same
 * shared classifier (secret-patterns.ts) unless it needs its own.
 */
export const CONNECTORS: Connector[] = [
  { id: "github_secret_scan", name: "GitHub public code search", run: runGithubSecretScan },
  { id: "pastebin_scan", name: "Pastebin public paste search", run: runPastebinScan },
  { id: "dehashed_scan", name: "DeHashed breach search", run: runDehashedScan },
  { id: "leakcheck_scan", name: "LeakCheck breach search", run: runLeakCheckScan },
  { id: "gitlab_secret_scan", name: "GitLab public code search", run: runGitlabSecretScan },
  { id: "security_blog_rss", name: "Security research blog RSS (reputation protection)", run: runSecurityBlogRss },
];

export async function runConnector(id: string, env: Env, tenantId: string): Promise<ConnectorRunSummary | null> {
  const connector = CONNECTORS.find((c) => c.id === id);
  if (!connector) return null;
  return connector.run(env, tenantId);
}

/** Runs every registered connector for one tenant. One connector throwing does not stop the others --
 * each failure becomes an `errors` entry on that connector's own summary, same best-effort posture
 * as every connector's own per-query error handling. */
export async function runAllConnectors(env: Env, tenantId: string): Promise<ConnectorRunSummary[]> {
  const summaries: ConnectorRunSummary[] = [];
  for (const connector of CONNECTORS) {
    try {
      summaries.push(await connector.run(env, tenantId));
    } catch (error) {
      summaries.push({
        connector: connector.id,
        tenant_id: tenantId,
        queries_run: 0,
        items_seen: 0,
        findings_created: 0,
        errors: [error instanceof Error ? error.message : String(error)],
      });
    }
  }
  return summaries;
}
