import type { RateLimitEnv } from "../../shared/rate-limit";
export interface Env extends RateLimitEnv {
  /** D1-backed audit trail for this engine — every gate decision and every audit node write lands here.
   * Also hosts the ThreatOps-specific asset inventory and findings tables (see threat-intel.ts) --
   * one dedicated database per engine, same convention as the other five DSL-engine services. */
  AUDIT_DB: D1Database;
  /** Workers AI binding, used when the resolved reasoner provider is "workers_ai". */
  AI?: Ai;

  BASYRIX_LLM_PROVIDER?: "workers_ai" | "self_hosted" | "azure_foundry";
  BASYRIX_LLM_MODEL?: string;
  /** "auto" picks live reasoning when the resolved provider is configured, otherwise falls back to the deterministic mock reasoner. */
  BASYRIX_REASONER_MODE?: "auto" | "mock" | "live";

  BASYRIX_LLM_BASE_URL?: string;
  BASYRIX_LLM_API_KEY?: string;

  AZURE_FOUNDRY_ENDPOINT?: string;
  AZURE_FOUNDRY_API_KEY?: string;
  AZURE_FOUNDRY_API_VERSION?: string;

  /** GitHub PAT with public `search` scope, used by connectors/github-secret-scan.ts.
   * Connector is a documented no-op without it -- never fails the run, see that file. */
  GITHUB_TOKEN?: string;
  /** Keyword-searchable paste-dump index used by connectors/pastebin-scan.ts for discovery
   * (Pastebin's own official scraping API needs a static whitelisted IP, incompatible with
   * a Worker's dynamic outbound IPs -- see that file's doc comment). Defaults to psbdmp.ws. */
  PASTEBIN_SEARCH_API_URL?: string;

  /** DeHashed breach-search API key, used by connectors/dehashed-scan.ts. No-op without it. */
  DEHASHED_API_KEY?: string;
  DEHASHED_API_BASE_URL?: string; // override if DeHashed's documented v2 API surface changes

  /** LeakCheck breach-search API key, used by connectors/leakcheck-scan.ts. Optional -- the
   * connector defaults to LeakCheck's free public (no-key) email-lookup endpoint without it. */
  LEAKCHECK_API_KEY?: string;
  LEAKCHECK_API_BASE_URL?: string;

  /** GitLab PAT with `read_api` scope, used by connectors/gitlab-secret-scan.ts. No-op without it. */
  GITLAB_TOKEN?: string;
  GITLAB_API_BASE_URL?: string;

  /** Comma-separated RSS/Atom feed URLs for connectors/security-blog-rss.ts. Optional -- a
   * built-in default feed list is used when unset. */
  SECURITY_BLOG_FEEDS?: string;

  /** NVD API key (free) for enrichment/nvd.ts -- optional, raises the rate limit from 5/30s
   * to 50/30s. CISA KEV enrichment (enrichment/cisa-kev.ts) needs no key at all. */
  NVD_API_KEY?: string;

  /** Entra ID app registration (AuditLog.Read.All application permission) for
   * correlation/entra-signin.ts's live sign-in correlation. Deliberately distinct from
   * AZURE_FOUNDRY_* above, which authenticates to Azure AI Foundry for LLM reasoning --
   * an unrelated system. No-op without all three. */
  AZURE_GRAPH_TENANT_ID?: string;
  AZURE_GRAPH_CLIENT_ID?: string;
  AZURE_GRAPH_CLIENT_SECRET?: string;
}
