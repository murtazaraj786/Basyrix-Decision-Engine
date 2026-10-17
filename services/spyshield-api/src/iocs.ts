/**
 * The in-memory IOC index every scan is matched against, and the feed store behind it.
 *
 * Storage: one D1 row per feed holding that feed's compact indicator set as JSON (see stix.ts).
 * ~11.5k indicators across all feeds is small enough that matching in memory beats issuing
 * per-value SQL, and a per-feed row keeps a refresh atomic -- a feed is replaced whole or not at
 * all, never left half-updated. Until a feed has been refreshed into D1 the bundled snapshot
 * (src/ioc-snapshot.json) stands in for it, so a fresh deployment detects from request one.
 *
 * The index is cached per isolate and keyed by the feeds' fetched_at stamps, so a refresh is
 * picked up on the next request without reloading ~0.5 MB of JSON on every scan.
 */
import snapshot from "./ioc-snapshot.json";
import { FEEDS, type Category, type FeedDefinition } from "./feed-catalog";
import { normalizeIoc, type CompactFeed, type IocType } from "./stix";

export interface IocHit {
  feed: FeedDefinition;
  family: string;
  watchware: boolean;
  type: IocType;
  value: string;
}

interface Entry {
  feed: number;
  family: number;
}

interface LoadedFeed {
  def: FeedDefinition;
  data: CompactFeed;
  fetched_at: string;
  source: "snapshot" | "live";
}

export class IocIndex {
  private readonly maps = new Map<IocType, Map<string, Entry[]>>();
  /** Feed-side file paths that end in "/" are directory indicators: anything beneath matches. */
  private readonly dirPaths: { prefix: string; entry: Entry }[] = [];
  readonly total: number;

  constructor(readonly feeds: LoadedFeed[], readonly version: string) {
    let total = 0;
    feeds.forEach((f, feedIdx) => {
      for (const [type, values] of Object.entries(f.data.iocs) as [IocType, [string, number][]][]) {
        let map = this.maps.get(type);
        if (!map) this.maps.set(type, (map = new Map()));
        for (const [value, family] of values) {
          const entry = { feed: feedIdx, family };
          const list = map.get(value);
          if (list) list.push(entry);
          else map.set(value, [entry]);
          if (type === "file_path" && value.endsWith("/")) this.dirPaths.push({ prefix: value, entry });
          total++;
        }
      }
    });
    this.total = total;
  }

  private hits(type: IocType, value: string, entries: Entry[] | undefined): IocHit[] {
    return (entries ?? []).map((e) => {
      const feed = this.feeds[e.feed];
      const fam = feed.data.families[e.family] ?? feed.data.families[0];
      return { feed: feed.def, family: fam?.name ?? feed.def.name, watchware: Boolean(fam?.watchware), type, value };
    });
  }

  lookup(type: IocType, raw: string): IocHit[] {
    const value = normalizeIoc(type, raw);
    return value ? this.hits(type, value, this.maps.get(type)?.get(value)) : [];
  }

  /** Exact host, then each parent domain (a.b.evil.com -> b.evil.com -> evil.com). Never the bare
   * TLD: a single-label "domain" in a feed would otherwise match half the internet. */
  lookupDomain(raw: string): IocHit[] {
    const host = normalizeIoc("domain", raw);
    const labels = host.split(".");
    const out: IocHit[] = [];
    for (let i = 0; i < labels.length - 1; i++) out.push(...this.lookup("domain", labels.slice(i).join(".")));
    return out;
  }

  /** A full on-device path: exact path indicators, directory indicators it sits beneath, and
   * file-name indicators matching its basename. */
  lookupPath(path: string): IocHit[] {
    const out = this.lookup("file_path", path);
    for (const { prefix, entry } of this.dirPaths) {
      if (path.startsWith(prefix) && path !== prefix) out.push(...this.hits("file_path", prefix, [entry]));
    }
    const base = path.split("/").filter(Boolean).pop();
    if (base) out.push(...this.lookup("file_name", base));
    return out;
  }

  feedSummary() {
    return this.feeds.map((f) => ({
      id: f.def.id,
      name: f.def.name,
      operator: f.def.operator ?? null,
      category: f.def.category,
      indicators: f.data.count,
      fetched_at: f.fetched_at,
      source: f.source,
    }));
  }
}

const SNAPSHOT = snapshot as unknown as { generated_at: string; feeds: Record<string, CompactFeed> };

export const FEED_SCHEMA = `CREATE TABLE IF NOT EXISTS feeds (
  feed_id TEXT PRIMARY KEY, name TEXT NOT NULL, operator TEXT, category TEXT NOT NULL, url TEXT NOT NULL,
  references_json TEXT NOT NULL DEFAULT '[]', data TEXT NOT NULL, count INTEGER NOT NULL, fetched_at TEXT NOT NULL)`;

interface FeedRow {
  feed_id: string;
  name: string;
  operator: string | null;
  category: string;
  url: string;
  references_json: string;
  data?: string;
  count: number;
  fetched_at: string;
}

let cached: IocIndex | null = null;

/** Test hook -- each test builds its own world. */
export function resetIndexCache(): void {
  cached = null;
}

export async function loadIndex(db: D1Database): Promise<IocIndex> {
  await db.prepare(FEED_SCHEMA).run();
  const { results: stamps } = await db.prepare("SELECT feed_id, fetched_at FROM feeds").all<{ feed_id: string; fetched_at: string }>();
  const version = [SNAPSHOT.generated_at, ...(stamps ?? []).map((r) => `${r.feed_id}@${r.fetched_at}`).sort()].join("|");
  if (cached && cached.version === version) return cached;

  const { results: rows } = (stamps ?? []).length
    ? await db.prepare("SELECT * FROM feeds").all<FeedRow>()
    : { results: [] as FeedRow[] };
  const live = new Map((rows ?? []).map((r) => [r.feed_id, r]));

  const loaded: LoadedFeed[] = [];
  for (const def of FEEDS) {
    const row = live.get(def.id);
    if (def.bundled && SNAPSHOT.feeds[def.id]) {
      // Transcribed feeds are only ever updated by a deploy, so the build's copy is authoritative.
      loaded.push({ def, data: SNAPSHOT.feeds[def.id], fetched_at: SNAPSHOT.generated_at, source: "snapshot" });
      live.delete(def.id);
    } else if (row?.data) {
      loaded.push({ def, data: JSON.parse(row.data), fetched_at: row.fetched_at, source: "live" });
      live.delete(def.id);
    } else if (SNAPSHOT.feeds[def.id]) {
      loaded.push({ def, data: SNAPSHOT.feeds[def.id], fetched_at: SNAPSHOT.generated_at, source: "snapshot" });
    }
  }
  // Feeds discovered from MVT's index after this build (see discoverFeeds) exist only in D1.
  for (const row of live.values()) {
    if (!row.data) continue;
    const def: FeedDefinition = {
      id: row.feed_id,
      name: row.name,
      ...(row.operator ? { operator: row.operator } : {}),
      category: row.category as Category,
      url: row.url,
      references: JSON.parse(row.references_json || "[]"),
    };
    loaded.push({ def, data: JSON.parse(row.data), fetched_at: row.fetched_at, source: "live" });
  }

  cached = new IocIndex(loaded, version);
  return cached;
}

export async function saveFeed(db: D1Database, def: FeedDefinition, data: CompactFeed, fetchedAt = new Date().toISOString()): Promise<void> {
  await db.prepare(FEED_SCHEMA).run();
  await db
    .prepare(
      `INSERT INTO feeds (feed_id, name, operator, category, url, references_json, data, count, fetched_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(feed_id) DO UPDATE SET name = excluded.name, operator = excluded.operator, category = excluded.category,
         url = excluded.url, references_json = excluded.references_json, data = excluded.data, count = excluded.count,
         fetched_at = excluded.fetched_at`
    )
    .bind(def.id, def.name, def.operator ?? null, def.category, def.url, JSON.stringify(def.references), JSON.stringify(data), data.count, fetchedAt)
    .run();
}
