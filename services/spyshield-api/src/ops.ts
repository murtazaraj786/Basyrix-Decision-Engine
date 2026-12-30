/**
 * Background operations: refreshing threat-intel feeds, retro-hunting old scans against new
 * indicators, and the aggregate God's Eye view.
 */
import { detect } from "./detect";
import { expireFamilyData } from "./family";
import type { Env } from "./env";
import { discoverFeeds, FEEDS, MVT_INDEX_URL, type FeedDefinition } from "./feed-catalog";
import { loadIndex, saveFeed } from "./iocs";
import { matchMalware, refreshMalwareFeeds } from "./malware";
import { sendToSecops, sendWebhook } from "./outbound";
import { parseStixBundle } from "./stix";
import {
  addAlert,
  enrollmentById,
  recordDelivery,
  ensureSchema,
  expireArtifacts,
  markRetroChecked,
  scansForRetrohunt,
  updateScanResult,
  type ScanRecord,
} from "./store";
import type { Verdict } from "./types";

// ---- feeds ---------------------------------------------------------------------------------------

export interface RefreshReport {
  refreshed: { id: string; indicators: number }[];
  failed: { id: string; error: string }[];
  discovered: string[];
}

/** Pulls every feed (plus any MVT has added since this build) into D1. One feed failing never
 * blocks the rest, and a failed feed keeps its previous indicators. */
export async function refreshFeeds(env: Env, fetcher: typeof fetch = fetch, only?: string): Promise<RefreshReport> {
  // Bundled feeds have no upstream to pull; they change with a deploy (and its snapshot).
  let feeds: FeedDefinition[] = FEEDS.filter((f) => !f.bundled);
  const discovered: string[] = [];
  if (!only) {
    try {
      const res = await fetcher(MVT_INDEX_URL);
      if (res.ok) {
        const extra = discoverFeeds(await res.text());
        feeds = feeds.concat(extra);
        discovered.push(...extra.map((f) => f.id));
      }
    } catch {
      // The index is a nice-to-have; the known feeds still refresh.
    }
  } else {
    feeds = feeds.filter((f) => f.id === only);
  }

  const report: RefreshReport = { refreshed: [], failed: [], discovered };
  for (const feed of feeds) {
    try {
      const res = await fetcher(feed.url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = parseStixBundle(await res.json(), feed.name);
      if (data.count === 0) throw new Error("feed parsed to zero indicators; keeping previous set");
      await saveFeed(env.SPYSHIELD_DB, feed, data);
      report.refreshed.push({ id: feed.id, indicators: data.count });
    } catch (error) {
      report.failed.push({ id: feed.id, error: error instanceof Error ? error.message : String(error) });
    }
  }
  return report;
}

// ---- retro-hunt ----------------------------------------------------------------------------------

const RANK: Record<Verdict, number> = { clean: 0, at_risk: 1, suspicious: 2, compromised: 3 };

export interface RetrohuntReport {
  checked: number;
  new_hits: { scan_id: string; verdict: Verdict; new_findings: string[] }[];
}

/**
 * When researchers publish a new campaign, phones scanned last month may already have been hit.
 * Re-runs detection over stored (minimized) artifacts and raises an alert -- in-app, SecOps,
 * webhook -- for any scan that now matches something it didn't before. This is what one-off
 * scanners can't do: a scan keeps protecting you after you close the app.
 */
export async function retrohunt(env: Env, batch = 200, fetcher: typeof fetch = fetch): Promise<RetrohuntReport> {
  await ensureSchema(env.SPYSHIELD_DB);
  const index = await loadIndex(env.SPYSHIELD_DB);
  const scans = await scansForRetrohunt(env.SPYSHIELD_DB, batch);
  const report: RetrohuntReport = { checked: scans.length, new_hits: [] };

  for (const scan of scans) {
    const fresh = detect(
      { platform: scan.platform, source: scan.source, device: scan.device, artifacts: scan.artifacts },
      index,
      await matchMalware(env.SPYSHIELD_DB, scan.artifacts, scan.platform),
    );
    const before = new Set(scan.result.findings.filter((f) => f.kind === "ioc").map((f) => f.id));
    const added = fresh.findings.filter((f) => f.kind === "ioc" && !before.has(f.id));
    if (!added.length) {
      await markRetroChecked(env.SPYSHIELD_DB, scan.id);
      continue;
    }
    await updateScanResult(env.SPYSHIELD_DB, scan.id, fresh);
    const updated: ScanRecord = { ...scan, result: fresh, verdict: fresh.verdict, families: [...new Set(fresh.findings.filter((f) => f.kind === "ioc" && f.family).map((f) => f.family!))] };
    report.new_hits.push({ scan_id: scan.id, verdict: fresh.verdict, new_findings: added.map((f) => f.id) });

    await addAlert(env.SPYSHIELD_DB, {
      tenant_id: scan.tenant_id,
      subject: scan.subject,
      scan_id: scan.id,
      title: RANK[fresh.verdict] >= RANK.compromised ? "A past scan now matches known spyware or malware" : "A past scan matches newly published indicators",
      verdict: fresh.verdict,
    });
    if (scan.enrollment_id) {
      const enr = await enrollmentById(env.SPYSHIELD_DB, scan.enrollment_id);
      if (enr && !enr.revoked_at) {
        if (enr.forward_secops) await recordDelivery(env.SPYSHIELD_DB, enr.id, "secops", await sendToSecops(env, updated, "retrohunt"), "retrohunt");
        if (enr.webhook_url && enr.webhook_secret) {
          const d = await sendWebhook(enr.webhook_url, enr.webhook_secret, { type: "spyshield.retrohunt", scan_id: scan.id, verdict: fresh.verdict, findings: added }, fetcher);
          await recordDelivery(env.SPYSHIELD_DB, enr.id, "webhook", d, "retrohunt");
        }
      }
    }
  }
  return report;
}

export async function scheduled(env: Env): Promise<void> {
  await expireFamilyData(env.SPYSHIELD_DB);
  await refreshFeeds(env);
  await refreshMalwareFeeds(env);
  await retrohunt(env);
  await expireArtifacts(env.SPYSHIELD_DB);
}

// ---- God's Eye -----------------------------------------------------------------------------------

/**
 * The operator's global picture: where spyware is being found, which families, how fast. Built
 * only from aggregates -- country-level location, counts, family names. It deliberately cannot
 * show who a device belongs to or where a person is: a platform admin's cross-tenant view carries
 * no device labels or subjects at all. An enterprise sees its own fleet with device labels,
 * because those are its devices.
 */
export async function godseye(env: Env, tenantId: string | null, days = 30) {
  await ensureSchema(env.SPYSHIELD_DB);
  const db = env.SPYSHIELD_DB;
  const since = new Date(Date.now() - days * 86_400_000).toISOString();
  const where = tenantId === null ? "WHERE created_at >= ?" : "WHERE created_at >= ? AND tenant_id = ?";
  const binds = tenantId === null ? [since] : [since, tenantId];

  const totals = await db
    .prepare(
      `SELECT COUNT(*) AS scans,
        SUM(CASE WHEN verdict = 'compromised' THEN 1 ELSE 0 END) AS compromised,
        SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END) AS suspicious,
        SUM(CASE WHEN verdict = 'at_risk' THEN 1 ELSE 0 END) AS at_risk,
        SUM(CASE WHEN verdict = 'clean' THEN 1 ELSE 0 END) AS clean,
        SUM(CASE WHEN platform = 'ios' THEN 1 ELSE 0 END) AS ios,
        SUM(CASE WHEN platform = 'android' THEN 1 ELSE 0 END) AS android
       FROM scans ${where}`
    )
    .bind(...binds)
    .first<Record<string, number | null>>();

  const { results: countries } = await db
    .prepare(
      `SELECT COALESCE(country, 'XX') AS country, COUNT(*) AS scans,
        SUM(CASE WHEN verdict = 'compromised' THEN 1 ELSE 0 END) AS compromised,
        SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END) AS suspicious
       FROM scans ${where} GROUP BY COALESCE(country, 'XX') ORDER BY compromised DESC, suspicious DESC, scans DESC LIMIT 250`
    )
    .bind(...binds)
    .all();

  const { results: timeline } = await db
    .prepare(
      `SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS scans,
        SUM(CASE WHEN verdict = 'compromised' THEN 1 ELSE 0 END) AS compromised,
        SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END) AS suspicious
       FROM scans ${where} GROUP BY day ORDER BY day`
    )
    .bind(...binds)
    .all();

  const { results: hitRows } = await db
    .prepare(`SELECT families_json, verdict FROM scans ${where} AND families_json != '[]'`)
    .bind(...binds)
    .all<{ families_json: string; verdict: Verdict }>();
  const familyCounts = new Map<string, number>();
  for (const r of hitRows ?? []) for (const f of JSON.parse(r.families_json) as string[]) familyCounts.set(f, (familyCounts.get(f) ?? 0) + 1);

  const { results: recentRows } = await db
    .prepare(`SELECT created_at, country, platform, verdict, families_json, device_json FROM scans ${where} AND verdict IN ('compromised', 'suspicious') ORDER BY created_at DESC LIMIT 40`)
    .bind(...binds)
    .all<{ created_at: string; country: string | null; platform: string; verdict: Verdict; families_json: string; device_json: string }>();

  const index = await loadIndex(db);
  return {
    scope: tenantId === null ? "global" : "tenant",
    window_days: days,
    totals: totals ?? {},
    countries: countries ?? [],
    timeline: timeline ?? [],
    families: [...familyCounts.entries()].map(([family, hits]) => ({ family, hits })).sort((a, b) => b.hits - a.hits),
    recent: (recentRows ?? []).map((r) => ({
      ts: r.created_at,
      country: r.country ?? "XX",
      platform: r.platform,
      verdict: r.verdict,
      families: JSON.parse(r.families_json),
      ...(tenantId !== null ? { device: (JSON.parse(r.device_json) as { label?: string; model?: string }).label ?? (JSON.parse(r.device_json) as { model?: string }).model ?? null } : {}),
    })),
    intel: { indicators: index.total, feeds: index.feedSummary() },
  };
}
