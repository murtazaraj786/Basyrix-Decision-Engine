import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { entityQuery, ipInCidr, matchesEntity } from "../src/intel";
import { addFeedWrites, bulkUpsertIndicators, feedWritesToday, findIndicatorsForEntities, pruneFeedIndicators, resetSchemaCacheForTests, saveIntelList, type Indicator } from "../src/store";
import { fetchFeodoTracker, fetchIpsum, fetchSiCertHashes, fetchOpenPhish, fetchSpamhausDrop } from "../src/feeds";
import { sqliteD1 } from "./sqlite-d1";

const ind = (over: Partial<Indicator> & Pick<Indicator, "value" | "indicator_type" | "source">): Indicator => ({
  id: `${over.source}-${over.value}`, threat_level: "high", confidence: 0.8, feed_source: null, region: null,
  first_seen: "2026-10-01T00:00:00Z", last_seen: "2026-10-01T00:00:00Z", ingested_at: "2026-10-01T00:00:00Z", ...over,
});

describe("intel matching rules", () => {
  it("matches an IP against ThreatFox ip:port and bare-IP lists", () => {
    const ip = { kind: "ip", value: "1.2.3.4" } as const;
    expect(matchesEntity(ip, "1.2.3.4")).toBe(true);
    expect(matchesEntity(ip, "1.2.3.4:443")).toBe(true);
    expect(matchesEntity(ip, "1.2.3.45")).toBe(false);
    expect(matchesEntity(ip, "1.2.3.45:443")).toBe(false);
  });
  it("matches a domain against domains and URLs on exactly that host", () => {
    const d = { kind: "domain", value: "Evil.Example" } as const;
    expect(matchesEntity(d, "evil.example")).toBe(true);
    expect(matchesEntity(d, "http://evil.example/payload.exe")).toBe(true);
    expect(matchesEntity(d, "https://evil.example")).toBe(true);
    expect(matchesEntity(d, "http://evil.example.attacker.net/")).toBe(false);
    expect(matchesEntity(d, "http://notevil.example/")).toBe(false);
  });
  it("ignores kinds intel can't match", () => {
    expect(entityQuery({ kind: "user", value: "a@b.c" })).toBeNull();
  });
  it("matches IPs into CIDR netblocks", () => {
    expect(ipInCidr("203.0.113.77", "203.0.113.0/24")).toBe(true);
    expect(ipInCidr("203.0.114.1", "203.0.113.0/24")).toBe(false);
    expect(ipInCidr("10.1.2.3", "10.0.0.0/8")).toBe(true);
    expect(ipInCidr("not-an-ip", "10.0.0.0/8")).toBe(false);
  });
});

describe("bulk feed writes and intel recall (real SQL)", () => {
  let db: ReturnType<typeof sqliteD1>;
  beforeEach(() => {
    resetSchemaCacheForTests();
    db = sqliteD1();
  });

  it("upserts in bulk and merges repeats by the same rule as single writes", async () => {
    await bulkUpsertIndicators(db, [
      ind({ value: "1.2.3.4:443", indicator_type: "ip:port", source: "ThreatFox", threat_level: "critical", confidence: 0.6, feed_source: "Cobalt Strike" }),
      ind({ value: "evil.example", indicator_type: "domain", source: "ThreatFox" }),
    ]);
    // Same key again: lower severity, higher confidence, later last_seen.
    await bulkUpsertIndicators(db, [ind({ value: "1.2.3.4:443", indicator_type: "ip:port", source: "ThreatFox", threat_level: "medium", confidence: 0.9, last_seen: "2026-10-05T00:00:00Z" })]);
    const rows = db.raw.prepare("SELECT value, threat_level, confidence, feed_source, last_seen FROM indicators ORDER BY value").all() as Array<Record<string, unknown>>;
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ value: "1.2.3.4:443", threat_level: "critical", confidence: 0.9, feed_source: "Cobalt Strike", last_seen: "2026-10-05T00:00:00Z" });
  });

  it("collapses a value listed twice in one feed", async () => {
    const r = await bulkUpsertIndicators(db, [ind({ value: "5.6.7.8", indicator_type: "ip", source: "IPsum" }), ind({ value: "5.6.7.8", indicator_type: "ip", source: "IPsum" })]);
    expect(r.rows).toBe(1);
  });

  it("finds indicators for a situation's entities, including netblocks, within the tenant's view", async () => {
    await bulkUpsertIndicators(db, [
      ind({ value: "1.2.3.4:443", indicator_type: "ip:port", source: "ThreatFox", feed_source: "Cobalt Strike" }),
      ind({ value: "http://evil.example/a.exe", indicator_type: "url", source: "URLhaus", feed_source: "malware_download" }),
    ]);
    await saveIntelList(db, { name: "Spamhaus DROP", source: "Spamhaus DROP", family: "Hijacked netblock", kind: "cidr", threat_level: "high", confidence: 0.95, items: ["203.0.113.0/24"] });
    await saveIntelList(db, { name: "Tor Project", source: "Tor Project", family: "Tor exit node", kind: "ip", threat_level: "low", confidence: 1, items: ["185.220.101.42"] });
    await bulkUpsertIndicators(db, [ind({ value: "9.9.9.9", indicator_type: "ip", source: "manual" })], { tenantId: "tenant-b" });
    const hits = await findIndicatorsForEntities(db, "tenant-a", [
      { kind: "ip", value: "1.2.3.4" },
      { kind: "domain", value: "evil.example" },
      { kind: "ip", value: "203.0.113.9" },
      { kind: "ip", value: "9.9.9.9" },
      { kind: "ip", value: "185.220.101.42" },
      { kind: "user", value: "alice@example.com" },
    ]);
    const seen = hits.map((h) => `${h.value}->${h.indicator.source}`).sort();
    expect(seen).toEqual(["1.2.3.4->ThreatFox", "185.220.101.42->Tor Project", "203.0.113.9->Spamhaus DROP", "evil.example->URLhaus"]);
  });

  it("doesn't rewrite a row the feed lists again unchanged on the same day", async () => {
    const row = ind({ value: "http://x.test/a", indicator_type: "url", source: "URLhaus", last_seen: "2026-10-08T01:00:00Z" });
    const first = await bulkUpsertIndicators(db, [row]);
    expect(first.written).toBeGreaterThan(0);
    const again = await bulkUpsertIndicators(db, [{ ...row, last_seen: "2026-10-08T07:00:00Z", ingested_at: "2026-10-08T07:00:00Z" }]);
    expect(again.written).toBe(0);
    const nextDay = await bulkUpsertIndicators(db, [{ ...row, last_seen: "2026-10-09T01:00:00Z" }]);
    expect(nextDay.written).toBe(1);
  });

  it("stops at the daily write budget and says so", async () => {
    const many = Array.from({ length: 250 }, (_, i) => ind({ value: `http://x.test/${i}`, indicator_type: "url", source: "URLhaus" }));
    // SQLite reports one change per row; D1 also counts index entries, hence the 3x headroom check.
    const r = await bulkUpsertIndicators(db, many, { budget: { remaining: 350 } });
    expect(r.stopped).toBe(true);
    expect(r.rows).toBe(100);
    const deferred = await bulkUpsertIndicators(db, many, { budget: { remaining: 0 } });
    expect(deferred).toMatchObject({ rows: 0, written: 0, stopped: true });
    expect((db.raw.prepare("SELECT COUNT(*) AS n FROM indicators").get() as { n: number }).n).toBe(100);
    await addFeedWrites(db, 7, "2026-10-09");
    await addFeedWrites(db, 5, "2026-10-09");
    expect(await feedWritesToday(db, "2026-10-09")).toBe(12);
  });

  it("prunes only the given feed's stale rows", async () => {
    await bulkUpsertIndicators(db, [
      ind({ value: "1.1.1.1", indicator_type: "ip", source: "IPsum", last_seen: "2026-09-01T00:00:00Z" }),
      ind({ value: "2.2.2.2", indicator_type: "ip", source: "IPsum", last_seen: "2026-10-08T00:00:00Z" }),
      ind({ value: "3.3.3.3", indicator_type: "ip", source: "Tor Project", last_seen: "2026-09-01T00:00:00Z" }),
    ]);
    expect(await pruneFeedIndicators(db, "IPsum", "2026-10-06T00:00:00Z")).toBe(1);
    const left = (db.raw.prepare("SELECT value FROM indicators ORDER BY value").all() as Array<{ value: string }>).map((r) => r.value);
    expect(left).toEqual(["2.2.2.2", "3.3.3.3"]);
  });
});

describe("new feed parsers", () => {
  const original = globalThis.fetch;
  afterEach(() => { globalThis.fetch = original; });
  const serve = (body: string) => { globalThis.fetch = vi.fn().mockResolvedValue(new Response(body, { status: 200 })); };

  it("Feodo Tracker: ip:port with the malware family", async () => {
    serve(JSON.stringify([{ ip_address: "50.16.16.211", port: 443, status: "online", malware: "QakBot", first_seen: "2026-10-01 10:00:00", last_online: "2026-10-08" }, { ip_address: "bad", port: 1 }]));
    const out = await fetchFeodoTracker();
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ value: "50.16.16.211:443", indicator_type: "ip:port", feed_source: "QakBot", threat_level: "critical", source: "Feodo Tracker" });
  });
  it("OpenPhish: one URL per line", async () => {
    serve("https://phish.example/login\n\nnot a url\nhttp://x.test/\n");
    expect((await fetchOpenPhish()).map((i) => i.value)).toEqual(["https://phish.example/login", "http://x.test/"]);
  });
  it("imports distinct SI-CERT hashes and rejects empty or malformed updates", async () => {
    const hash = "ab".repeat(32);
    serve(`# SHA-256\r\n${hash}\r\n${hash.toUpperCase()}\r\n`);
    expect(await fetchSiCertHashes()).toMatchObject([{ indicator_type: "sha256_hash", source: "SI-CERT", value: hash }]);
    expect(fetch).toHaveBeenCalledWith("https://www.cert.si/misp/sha256/list.txt");
    for (const body of ["", "<html>Unavailable</html>", hash + "\ntruncated"]) {
      serve(body);
      await expect(fetchSiCertHashes()).rejects.toThrow(/empty or invalid SHA-256/);
    }
  });
  it("IPsum: first column of each line", async () => {
    serve("# comment\n1.2.3.4\t7\n5.6.7.8\t3\nnope\n");
    expect((await fetchIpsum()).map((i) => i.value)).toEqual(["1.2.3.4", "5.6.7.8"]);
  });
  it("Spamhaus DROP: CIDRs from JSON lines", async () => {
    serve('{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"type":"metadata","timestamp":1}\n');
    const out = await fetchSpamhausDrop();
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ value: "1.10.16.0/20", indicator_type: "cidr", feed_source: "Hijacked netblock (SBL256894)" });
  });
});
