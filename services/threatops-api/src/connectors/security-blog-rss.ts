/**
 * First-party connector: polls a configurable list of security research blog
 * RSS/Atom feeds and ingests a finding whenever an item's title+summary
 * mentions a monitored asset (company_name, brand, executive_name, product)
 * OR an explicit watchlist term (see threat-intel.ts's WatchlistTerm doc
 * comment for why the confirmation bar is lower here than the credential
 * connectors) -- this is "reputation protection": surfacing that your brand,
 * product, or exec was named somewhere in security research, not proving a
 * credential leak. Any CVE ID mentioned in a matched item is additionally
 * enriched via NVD + CISA KEV (cve-enrichment.ts).
 *
 * The default feed list is a small set of well-known security research
 * outlets' public RSS feeds; feed URLs do change over time, so
 * `SECURITY_BLOG_FEEDS` (comma-separated URLs) overrides the default list
 * entirely when set, same override pattern as the other connectors.
 */
import type { Env } from "../env";
import { extractCveIds, enrichCve } from "../enrichment/cve-enrichment";
import { ingestFinding, listAssets, listWatchlistTerms, matchAssets, matchWatchlist, type AIAnalysis, type RiskFactors } from "../threat-intel";
import type { ConnectorRunSummary } from "./github-secret-scan";

const DEFAULT_FEEDS = [
  "https://krebsonsecurity.com/feed/",
  "https://www.bleepingcomputer.com/feed/",
  "https://thehackernews.com/feeds/posts/default",
  "https://www.darkreading.com/rss.xml",
];

interface FeedItem {
  title: string;
  link: string;
  summary: string;
  publishedAt: string | null;
}

function decodeEntities(text: string): string {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;/g, "'")
    .replace(/<[^>]+>/g, " ")
    .trim();
}

function extractTag(block: string, tag: string): string | null {
  const match = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i"));
  return match ? decodeEntities(match[1]) : null;
}

/** Deliberately minimal, non-spec-compliant RSS 2.0 / Atom parser -- regex-based item
 * extraction good enough for these feeds' typical structure, not a general XML parser.
 * Swap for a real XML parsing library if feed diversity grows past what this handles. */
export function parseFeed(xml: string): FeedItem[] {
  const items: FeedItem[] = [];
  const blocks = xml.match(/<item[\s\S]*?<\/item>/gi) ?? xml.match(/<entry[\s\S]*?<\/entry>/gi) ?? [];
  for (const block of blocks) {
    const title = extractTag(block, "title");
    if (!title) continue;
    const linkTag = block.match(/<link[^>]*href="([^"]+)"/i);
    const link = linkTag ? linkTag[1] : (extractTag(block, "link") ?? "");
    const summary = extractTag(block, "description") ?? extractTag(block, "summary") ?? extractTag(block, "content") ?? "";
    const publishedAt = extractTag(block, "pubDate") ?? extractTag(block, "published") ?? extractTag(block, "updated");
    items.push({ title, link, summary, publishedAt });
  }
  return items;
}

async function fetchFeed(url: string): Promise<FeedItem[]> {
  const res = await fetch(url, { headers: { "User-Agent": "basyrix-threatops-connector", Accept: "application/rss+xml, application/atom+xml, text/xml" } });
  if (!res.ok) throw new Error(`Feed fetch failed: HTTP ${res.status} for ${url}`);
  return parseFeed(await res.text());
}

function buildAIAnalysis(matchLabel: string, item: FeedItem, cveIds: string[], kevHit: boolean): AIAnalysis {
  return {
    threat_category: "Brand/reputation mention in security research",
    confidence: 0.6, // keyword match against a watchlist/asset, not a deep classification
    severity: kevHit ? "critical" : "medium",
    mitre_attack_techniques: [],
    threat_actor: null,
    campaign: null,
    malware_family: null,
    credential_validity_likelihood: null,
    business_impact: `"${item.title}" mentions monitored term '${matchLabel}'.${cveIds.length ? ` References ${cveIds.join(", ")}${kevHit ? " (at least one is CISA KEV-listed as actively exploited)" : ""}.` : ""}`,
    recommended_actions:
      kevHit
        ? ["Check exposure to the referenced actively-exploited CVE(s) immediately", "Review the article for context on why the monitored term was named"]
        : ["Review the article for context on why the monitored term was named", "No action needed if this is routine industry coverage rather than an incident involving you"],
  };
}

function buildRiskFactors(kevHit: boolean): RiskFactors {
  return {
    exposure: 0.6,
    exploitability: kevHit ? 0.7 : 0.2,
    credential_sensitivity: 0.1,
    business_criticality: 0.5,
    attack_surface: 0.3,
    threat_actor_reputation: 0.3,
    known_exploitation: kevHit,
    recency_days: 0,
  };
}

/** Runs one scan for one tenant across all configured feeds. Best-effort per feed. */
export async function runSecurityBlogRss(env: Env, tenantId: string): Promise<ConnectorRunSummary> {
  const summary: ConnectorRunSummary = { connector: "security_blog_rss", tenant_id: tenantId, queries_run: 0, items_seen: 0, findings_created: 0, errors: [] };
  const feeds = env.SECURITY_BLOG_FEEDS ? env.SECURITY_BLOG_FEEDS.split(",").map((f) => f.trim()).filter(Boolean) : DEFAULT_FEEDS;

  const [assets, watchlist] = await Promise.all([listAssets(env.AUDIT_DB, tenantId), listWatchlistTerms(env.AUDIT_DB, tenantId)]);
  const relevantAssetTypes = new Set(["company_name", "brand", "executive_name", "product"]);
  const reputationAssets = assets.filter((a) => relevantAssetTypes.has(a.type));

  for (const feedUrl of feeds) {
    let items: FeedItem[];
    try {
      items = await fetchFeed(feedUrl);
      summary.queries_run++;
    } catch (error) {
      summary.errors.push(error instanceof Error ? error.message : String(error));
      continue;
    }
    summary.items_seen += items.length;

    for (const item of items) {
      const text = `${item.title} ${item.summary}`;
      const matchedAssets = matchAssets(text, reputationAssets);
      const matchedTerms = matchWatchlist(text, watchlist);
      if (matchedAssets.length === 0 && matchedTerms.length === 0) continue;

      const matchLabel = matchedAssets[0]?.value ?? matchedTerms[0]?.term ?? "unknown";
      const category = matchedAssets.find((a) => a.type === "executive_name") ? "executive_impersonation" : "dark_web_mention";

      const cveIds = extractCveIds(text);
      let kevHit = false;
      for (const cveId of cveIds) {
        try {
          const enrichment = await enrichCve(cveId, env);
          if (enrichment.cisa_kev) kevHit = true;
        } catch {
          // enrichment is best-effort -- a lookup failure doesn't block ingesting the mention itself
        }
      }

      await ingestFinding(env.AUDIT_DB, {
        tenant_id: tenantId,
        category,
        source: { type: "security_blog", name: item.link || feedUrl, collected_at: new Date().toISOString() },
        raw_excerpt: `${item.title} — ${item.summary}`.slice(0, 300),
        ai: buildAIAnalysis(matchLabel, item, cveIds, kevHit),
        risk_factors: buildRiskFactors(kevHit),
      });
      summary.findings_created++;
    }
  }

  return summary;
}
