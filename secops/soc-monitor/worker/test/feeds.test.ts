import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fetchThreatFoxRecent, fetchUrlhausRecent } from "../src/feeds";

const URLHAUS_CSV = [
  "################################################################",
  "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #",
  "################################################################",
  "#",
  '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter',
  '"111","2026-07-23 10:00:00","http://example.test/a","online","2026-07-23 10:00:00","malware_download","elf,mips","https://urlhaus.abuse.ch/url/111/","reporter1"',
  '"112","2026-07-23 12:00:00","http://example.test/b,with-comma","online","2026-07-23 12:00:00","malware_download","","https://urlhaus.abuse.ch/url/112/","reporter2"',
].join("\n");

const THREATFOX_JSON = {
  "9001": [
    {
      ioc_value: "bad.example.test",
      ioc_type: "domain",
      threat_type: "payload_delivery",
      malware: "js.clearfake",
      malware_printable: "ClearFake",
      first_seen_utc: "2026-07-23 09:00:00",
      last_seen_utc: null,
      confidence_level: 95,
    },
  ],
  "9002": [
    {
      ioc_value: "1.2.3.4:8080",
      ioc_type: "ip:port",
      threat_type: "botnet_cc",
      malware: null,
      malware_printable: null,
      first_seen_utc: "2026-07-23 08:00:00",
      last_seen_utc: "2026-07-23 11:00:00",
      confidence_level: 60,
    },
  ],
};

describe("fetchUrlhausRecent", () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("parses CSV rows (including a quoted field containing a comma) into indicators", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(new Response(URLHAUS_CSV, { status: 200 }));
    const indicators = await fetchUrlhausRecent();
    expect(indicators).toHaveLength(2);
    const [newest, oldest] = indicators;
    expect(newest.id).toBe("urlhaus-112");
    expect(newest.value).toBe("http://example.test/b,with-comma");
    expect(newest.source).toBe("URLhaus");
    expect(newest.indicator_type).toBe("url");
    expect(newest.feed_source).toBe("malware_download");
    expect(newest.last_seen).toBe("2026-07-23T12:00:00Z");
    expect(oldest.id).toBe("urlhaus-111");
  });

  it("throws with a clear message on a non-ok response", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(new Response("", { status: 503 }));
    await expect(fetchUrlhausRecent()).rejects.toThrow(/URLhaus fetch failed: HTTP 503/);
  });
});

describe("fetchThreatFoxRecent", () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("parses the keyed JSON export into indicators with derived threat_level", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify(THREATFOX_JSON), { status: 200 }));
    const indicators = await fetchThreatFoxRecent();
    expect(indicators).toHaveLength(2);
    const high = indicators.find((i) => i.id === "threatfox-9001")!;
    expect(high.value).toBe("bad.example.test");
    expect(high.source).toBe("ThreatFox");
    expect(high.threat_level).toBe("critical"); // confidence 95 -> critical
    expect(high.confidence).toBe(0.95);
    expect(high.feed_source).toBe("ClearFake");

    const medium = indicators.find((i) => i.id === "threatfox-9002")!;
    expect(medium.threat_level).toBe("medium"); // confidence 60 -> medium
    expect(medium.last_seen).toBe("2026-07-23T11:00:00Z");
  });

  it("throws with a clear message on a non-ok response", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(new Response("", { status: 500 }));
    await expect(fetchThreatFoxRecent()).rejects.toThrow(/ThreatFox fetch failed: HTTP 500/);
  });
});

describe("MAX_INDICATORS_PER_FEED cap", () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("caps URLhaus results at 100 even if the feed returns more", async () => {
    const header = "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter";
    const rows = Array.from(
      { length: 150 },
      (_, i) => `"${i}","2026-07-23 10:${String(i % 60).padStart(2, "0")}:00","http://example.test/${i}","online","2026-07-23 10:00:00","malware_download","","",""`
    );
    globalThis.fetch = vi.fn().mockResolvedValue(new Response([header, ...rows].join("\n"), { status: 200 }));
    const indicators = await fetchUrlhausRecent();
    expect(indicators.length).toBeLessThanOrEqual(100);
  });
});
