import { afterEach, describe, expect, it, vi } from "vitest";

import {
  fetchIntelIndicators,
  readBridgeConfig,
  toPortalConfidence,
  toPortalIndicator,
  toPortalType,
  type IntelApiRow,
} from "../src/intel-bridge";

const ROW: IntelApiRow = {
  id: "abc123",
  indicator_type: "ipv4-addr",
  value: "45.83.64.1",
  threat_level: "high",
  confidence: "High",
  feed_source: "GreenSnow",
  first_seen: "2026-08-17T08:00:00.000Z",
  last_seen: "2026-08-17T10:00:00.000Z",
  sightings: 3,
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("readBridgeConfig", () => {
  it("is off unless both the URL and the key are present", () => {
    expect(readBridgeConfig({})).toBeNull();
    expect(readBridgeConfig({ SECOPS_INTEL_API_URL: "https://intel.example" })).toBeNull();
    expect(readBridgeConfig({ SECOPS_INTEL_API_KEY: "k" })).toBeNull();
  });

  it("trims the trailing slash so the request path is not doubled", () => {
    const config = readBridgeConfig({ SECOPS_INTEL_API_URL: "https://intel.example/", SECOPS_INTEL_API_KEY: "k" });
    expect(config?.baseUrl).toBe("https://intel.example");
  });

  it("defaults the limit and caps a silly one", () => {
    const base = { SECOPS_INTEL_API_URL: "https://intel.example", SECOPS_INTEL_API_KEY: "k" };
    expect(readBridgeConfig(base)?.limit).toBe(200);
    expect(readBridgeConfig({ ...base, SECOPS_INTEL_MAX_INDICATORS: "50" })?.limit).toBe(50);
    expect(readBridgeConfig({ ...base, SECOPS_INTEL_MAX_INDICATORS: "999999" })?.limit).toBe(1000);
    expect(readBridgeConfig({ ...base, SECOPS_INTEL_MAX_INDICATORS: "nonsense" })?.limit).toBe(200);
  });
});

describe("mapping into the portal's vocabulary", () => {
  it("translates ECS indicator types", () => {
    expect(toPortalType("ipv4-addr", "45.83.64.1")).toBe("ip-dst");
    expect(toPortalType("ipv6-addr", "2001:db8::1")).toBe("ip-dst");
    expect(toPortalType("domain-name", "bad.example")).toBe("domain");
    expect(toPortalType("url", "http://bad.example/x")).toBe("url");
  });

  it("picks the hash algorithm from the value's length", () => {
    expect(toPortalType("file", "a".repeat(32))).toBe("md5");
    expect(toPortalType("file", "a".repeat(40))).toBe("sha1");
    expect(toPortalType("file", "a".repeat(64))).toBe("sha256");
  });

  it("passes an unknown type through rather than dropping the indicator", () => {
    expect(toPortalType("mutex", "Global\\x")).toBe("mutex");
  });

  it("converts the confidence label to the number the portal ranks on", () => {
    expect(toPortalConfidence("High")).toBe(0.9);
    expect(toPortalConfidence("medium")).toBe(0.6);
    expect(toPortalConfidence("LOW")).toBe(0.3);
    expect(toPortalConfidence("")).toBe(0.5);
  });

  it("maps a row onto the portal indicator shape", () => {
    const mapped = toPortalIndicator(ROW, "2026-08-17T11:00:00.000Z");

    expect(mapped).toEqual({
      id: "intel-abc123",
      value: "45.83.64.1",
      indicator_type: "ip-dst",
      threat_level: "high",
      confidence: 0.9,
      source: "GreenSnow",
      feed_source: null,
      region: null,
      first_seen: "2026-08-17T08:00:00.000Z",
      last_seen: "2026-08-17T10:00:00.000Z",
      ingested_at: "2026-08-17T11:00:00.000Z",
    });
  });

  it("keeps the feed name as source so each feed is its own filter bucket", () => {
    // The portal buckets its source filter on `feed_source || source`, so a
    // non-null feed_source here would collapse every feed into one label.
    const mapped = toPortalIndicator({ ...ROW, feed_source: "MalwareBazaar Recent CSV" }, "2026-08-17T11:00:00.000Z");
    expect(mapped?.source).toBe("MalwareBazaar Recent CSV");
    expect(mapped?.feed_source).toBeNull();
  });

  it("prefixes ids so they cannot collide with the native fetchers", () => {
    expect(toPortalIndicator(ROW, "2026-08-17T11:00:00.000Z")?.id).toBe("intel-abc123");
  });

  it("rejects a row with no value or no feed", () => {
    const now = "2026-08-17T11:00:00.000Z";
    expect(toPortalIndicator({ ...ROW, value: "  " }, now)).toBeNull();
    expect(toPortalIndicator({ ...ROW, feed_source: "" }, now)).toBeNull();
  });

  it("falls back to now when the row carries no timestamps", () => {
    const mapped = toPortalIndicator({ ...ROW, first_seen: null, last_seen: null }, "2026-08-17T11:00:00.000Z");
    expect(mapped?.last_seen).toBe("2026-08-17T11:00:00.000Z");
    expect(mapped?.first_seen).toBe("2026-08-17T11:00:00.000Z");
  });
});

describe("fetchIntelIndicators", () => {
  const config = { baseUrl: "https://intel.example", apiKey: "secret-key", limit: 25 };

  const CATALOGUE = [
    { name: "GreenSnow", available: true },
    { name: "ThreatView MD5 Hashes", available: true },
    { name: "PhishTank", available: false },
  ];

  /** Answers /feeds with the catalogue and /indicators with whatever rows are given. */
  function stubIntel(rowsByFeed: Record<string, IntelApiRow[]>, catalogue: unknown = CATALOGUE) {
    const calls: string[] = [];
    const fetchMock = vi.fn(async (url: string) => {
      calls.push(url);
      if (url.includes("/feeds")) return new Response(JSON.stringify(catalogue), { status: 200 });
      const feed = decodeURIComponent(new URL(url).searchParams.get("feed_source") ?? "");
      return new Response(JSON.stringify(rowsByFeed[feed] ?? []), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);
    return { calls, fetchMock };
  }

  it("asks each live feed for its own slice, and skips the unavailable ones", async () => {
    // A flat /indicators?limit=N pull returns whatever the last_seen tie-break
    // orders first -- one feed's worth -- because a sync stamps every row it
    // writes with the same timestamp.
    const hash = { ...ROW, id: "hash1", indicator_type: "file", value: "a".repeat(32), feed_source: "ThreatView MD5 Hashes" };
    const { calls } = stubIntel({ GreenSnow: [ROW], "ThreatView MD5 Hashes": [hash] });

    const indicators = await fetchIntelIndicators(config);

    expect(calls[0]).toBe("https://intel.example/feeds");
    expect(calls).toContain("https://intel.example/indicators?feed_source=GreenSnow&limit=12");
    expect(calls.some((u) => u.includes("PhishTank"))).toBe(false);
    expect(indicators.map((i) => i.source)).toEqual(["GreenSnow", "ThreatView MD5 Hashes"]);
    expect(indicators.map((i) => i.indicator_type)).toEqual(["ip-dst", "md5"]);
  });

  it("sends the api key on every call", async () => {
    const { fetchMock } = stubIntel({ GreenSnow: [ROW] });

    await fetchIntelIndicators(config);

    for (const call of fetchMock.mock.calls) {
      expect(call[1]).toEqual({ headers: { "x-api-key": "secret-key" } });
    }
  });

  it("never asks for a slice so small a feed cannot show up", async () => {
    const { calls } = stubIntel({ GreenSnow: [ROW] }, [
      ...Array.from({ length: 40 }, (_, i) => ({ name: `feed-${i}`, available: true })),
    ]);

    await fetchIntelIndicators(config);

    // 25 / 40 rounds to zero; the floor keeps every feed represented.
    expect(calls[1]).toContain("limit=5");
  });

  it("accepts an enveloped response as well as a bare array", async () => {
    vi.stubGlobal("fetch", async (url: string) =>
      url.includes("/feeds")
        ? new Response(JSON.stringify([{ name: "GreenSnow", available: true }]), { status: 200 })
        : new Response(JSON.stringify({ indicators: [ROW] }), { status: 200 }),
    );

    expect(await fetchIntelIndicators(config)).toHaveLength(1);
  });

  it("falls back to a flat pull when the catalogue is empty", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      calls.push(url);
      return url.includes("/feeds")
        ? new Response("[]", { status: 200 })
        : new Response(JSON.stringify([ROW]), { status: 200 });
    });

    expect(await fetchIntelIndicators(config)).toHaveLength(1);
    expect(calls[1]).toBe("https://intel.example/indicators?limit=25");
  });

  it("throws on a rejected catalogue call so the sync records the failure", async () => {
    // syncFeeds catches per feed and writes the message to the feed-sync table;
    // returning [] here would look like a successful empty pull instead.
    vi.stubGlobal("fetch", async () => new Response("unauthorised", { status: 401 }));

    await expect(fetchIntelIndicators(config)).rejects.toThrow("HTTP 401");
  });

  it("keeps the other feeds when one feed's request fails", async () => {
    vi.stubGlobal("fetch", async (url: string) => {
      if (url.includes("/feeds")) return new Response(JSON.stringify(CATALOGUE), { status: 200 });
      if (url.includes("GreenSnow")) return new Response("boom", { status: 500 });
      return new Response(JSON.stringify([{ ...ROW, feed_source: "ThreatView MD5 Hashes" }]), { status: 200 });
    });

    const indicators = await fetchIntelIndicators(config);

    expect(indicators.map((i) => i.source)).toEqual(["ThreatView MD5 Hashes"]);
  });

  it("skips unusable rows without failing the whole pull", async () => {
    stubIntel({ GreenSnow: [ROW, { ...ROW, id: "bad", value: "" }] });

    expect(await fetchIntelIndicators(config)).toHaveLength(1);
  });
});
