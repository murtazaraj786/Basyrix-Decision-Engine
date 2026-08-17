import { describe, expect, it } from "vitest";

import {
  FEEDS,
  csvRows,
  enabledFeeds,
  isDomain,
  isIpv4,
  isUrl,
  parseDomainLines,
  parseFeodoCsv,
  isPublicIpv4,
  parseHashLines,
  parseIpLines,
  parseIpsum,
  parseMalwareBazaarCsv,
  parseMalwareBazaarJson,
  parsePhishTankCsv,
  parseSslblCsv,
  parseThreatFoxJson,
  parseUrlLines,
  parseUrlhausCsv,
  resolveFeedUrl,
} from "../src/feeds";
import { buildIndicator, deterministicId } from "../src/indicators";
import { collectObservables, normaliseDefenderIncident, normaliseSentinelIncident } from "../src/connectors/microsoft";
import { normaliseSeverity, normaliseStatus, parseDate } from "../src/connectors/base";

const testFeed = (overrides: Partial<(typeof FEEDS)[number]> = {}) => ({
  name: "Test Feed",
  url: "https://example.test/feed",
  indicatorType: "url" as const,
  parse: parseUrlLines,
  threatLevel: "high" as const,
  confidence: "High" as const,
  reference: "https://example.test/",
  ...overrides,
});

describe("value predicates", () => {
  it("validates IPv4 including octet range", () => {
    expect(isIpv4("203.0.113.4")).toBe(true);
    expect(isIpv4("999.1.1.1")).toBe(false);
    expect(isIpv4("1.2.3")).toBe(false);
  });

  it("accepts only http(s) URLs", () => {
    expect(isUrl("https://a.test/x")).toBe(true);
    expect(isUrl("ftp://a.test/x")).toBe(false);
    expect(isUrl("not-a-url")).toBe(false);
  });

  it("rejects IPs and paths as domains", () => {
    expect(isDomain("bad.example")).toBe(true);
    expect(isDomain("203.0.113.4")).toBe(false);
    expect(isDomain("a.test/path")).toBe(false);
  });
});

describe("csv splitting", () => {
  it("honours quoted fields containing commas", () => {
    expect(csvRows('a,"b,c",d')).toEqual([["a", "b,c", "d"]]);
  });

  it("skips comments and blank lines", () => {
    expect(csvRows("# comment\n\na,b")).toEqual([["a", "b"]]);
  });
});

describe("parsers", () => {
  it("parses URL lines and drops non-URLs", () => {
    const parsed = parseUrlLines("# c\nhttps://bad.test/login\nnope\nftp://x.test/y");
    expect(parsed.map((p) => p.value)).toEqual(["https://bad.test/login"]);
  });

  it("parses IP lines", () => {
    expect(parseIpLines("203.0.113.4\n# c\nnot.an.ip\n198.51.100.7 extra").map((p) => p.value)).toEqual([
      "203.0.113.4",
      "198.51.100.7",
    ]);
  });

  it("captures the trailing comment on domain lines", () => {
    const parsed = parseDomainLines("bad.example # credential harvesting\nsecond.example");
    expect(parsed[0]).toMatchObject({ value: "bad.example", description: "credential harvesting" });
    expect(parsed).toHaveLength(2);
  });

  it("records the blocklist count from ipsum", () => {
    expect(parseIpsum("203.0.113.9\t7")[0].description).toBe("Reported by 7 blocklists");
  });

  it("parses PhishTank CSV, skipping the header", () => {
    const csv =
      "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n" +
      "8412,https://phish.test/login,https://phishtank.org/x,2026-08-15 09:00:00,yes,,yes,Microsoft\n";
    const parsed = parsePhishTankCsv(csv);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].value).toBe("https://phish.test/login");
    expect(parsed[0].description).toContain("Microsoft");
    expect(parsed[0].firstSeen).toBe("2026-08-15T09:00:00.000Z");
    expect(parsed[0].tags).toContain("target:Microsoft");
  });

  it("parses URLhaus CSV", () => {
    const csv =
      '"id","dateadded","url","url_status","last_online","threat","tags","link","reporter"\n' +
      '"1","2026-08-15 08:00:00","http://malware.test/p.bin","online","","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/1/","r"\n';
    const parsed = parseUrlhausCsv(csv);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].tags).toEqual(["elf", "mirai"]);
  });

  it("handles both Feodo column orders", () => {
    const parsed = parseFeodoCsv(
      "2026-08-15 08:00:00,203.0.113.20,443,online,,Dridex\n198.51.100.30,443,online,Emotet",
    );
    expect(parsed.map((p) => p.value)).toEqual(["203.0.113.20", "198.51.100.30"]);
  });

  it("parses SSLBL CSV", () => {
    expect(parseSslblCsv("# c\n2026-08-15 08:00:00,203.0.113.55,443")[0].value).toBe("203.0.113.55");
  });

  it("strips the port from ThreatFox network IOCs", () => {
    const parsed = parseThreatFoxJson(
      '{"data":[{"ioc":"203.0.113.77:8080","ioc_type":"ip:port","malware_printable":"Cobalt Strike"}]}',
    );
    expect(parsed[0].value).toBe("203.0.113.77");
    expect(parsed[0].description).toContain("Cobalt Strike");
  });

  it("requires a full sha256 from MalwareBazaar", () => {
    const parsed = parseMalwareBazaarJson(
      `{"data":[{"sha256_hash":"${"a".repeat(64)}"},{"sha256_hash":"short"}]}`,
    );
    expect(parsed).toHaveLength(1);
  });

  it("returns empty rather than throwing on malformed JSON", () => {
    expect(parseThreatFoxJson("<html>rate limited</html>")).toEqual([]);
    expect(parseMalwareBazaarJson("nonsense")).toEqual([]);
  });
});

describe("feed catalogue", () => {
  it("keeps keyed feeds disabled until the secret exists", () => {
    const names = enabledFeeds({}, "").map((f) => f.name);
    expect(names).toContain("OpenPhish");
    expect(names).not.toContain("PhishTank");
    expect(names).not.toContain("ThreatFox");
  });

  it("enables keyed feeds once the secret is present", () => {
    const names = enabledFeeds({ ABUSECH_AUTH_KEY: "k" }, "").map((f) => f.name);
    expect(names).toContain("ThreatFox");
    expect(names).toContain("MalwareBazaar Recent");
  });

  it("honours the disabled list", () => {
    expect(enabledFeeds({}, "OpenPhish, Tor Exit Nodes").map((f) => f.name)).not.toContain("OpenPhish");
  });

  it("templates the API key into the URL", () => {
    const phishtank = FEEDS.find((f) => f.name === "PhishTank")!;
    expect(resolveFeedUrl(phishtank, { PHISHTANK_APP_KEY: "abc123" })).toContain("abc123");
  });

  it("every feed declares usable metadata", () => {
    for (const feed of FEEDS) {
      expect(["low", "medium", "high", "critical"]).toContain(feed.threatLevel);
      expect(["Low", "Medium", "High"]).toContain(feed.confidence);
      expect(feed.url.startsWith("http")).toBe(true);
    }
  });
});

describe("indicator building", () => {
  it("populates ECS url fields and the domain alias", async () => {
    const record = await buildIndicator(testFeed(), { value: "https://phish.test/login?a=1" });
    const indicator = (record!.ecs.threat as any).indicator;
    expect(indicator.type).toBe("url");
    expect(indicator.url.domain).toBe("phish.test");
    expect(indicator.domain).toBe("phish.test");
  });

  it("detects type when the feed declares auto", async () => {
    const feed = testFeed({ indicatorType: "auto" });
    const cases: Record<string, string> = {
      "203.0.113.1": "ipv4-addr",
      "https://x.test/a": "url",
      "bad.example": "domain-name",
      [`${"d".repeat(64)}`]: "file",
      "user@bad.example": "email-addr",
    };
    for (const [value, expected] of Object.entries(cases)) {
      const record = await buildIndicator(feed, { value });
      expect(record?.indicatorType, value).toBe(expected);
    }
  });

  it("rejects values that do not match the declared type", async () => {
    expect(await buildIndicator(testFeed({ indicatorType: "ipv4-addr" }), { value: "nope" })).toBeNull();
    expect(await buildIndicator(testFeed({ indicatorType: "url" }), { value: "203.0.113.1" })).toBeNull();
    expect(await buildIndicator(testFeed(), { value: "   " })).toBeNull();
  });

  it("picks the hash algorithm by length", async () => {
    const feed = testFeed({ indicatorType: "file" });
    const sha = await buildIndicator(feed, { value: "b".repeat(64) });
    const md5 = await buildIndicator(feed, { value: "c".repeat(32) });
    expect((sha!.ecs.threat as any).indicator.file.hash.sha256).toBeTruthy();
    expect((md5!.ecs.threat as any).indicator.file.hash.md5).toBeTruthy();
  });

  it("gives the same id for the same feed and value, and different across feeds", async () => {
    const a1 = await buildIndicator(testFeed({ name: "Feed A" }), { value: "https://x.test/a" });
    const a2 = await buildIndicator(testFeed({ name: "Feed A" }), { value: "https://x.test/a" });
    const b = await buildIndicator(testFeed({ name: "Feed B" }), { value: "https://x.test/a" });
    expect(a1!.id).toBe(a2!.id);
    expect(a1!.id).not.toBe(b!.id);
  });

  it("sets expiry from the max age", async () => {
    const now = new Date("2026-08-16T12:00:00.000Z");
    const record = await buildIndicator(testFeed(), { value: "https://x.test/a" }, { now, maxAgeHours: 24 });
    expect(record!.expiresAt).toBe("2026-08-17T12:00:00.000Z");
  });

  it("hashes case- and whitespace-insensitively", async () => {
    expect(await deterministicId("URL", " A ", "Feed")).toBe(await deterministicId("url", "a", "feed"));
  });
});

describe("connector normalisation", () => {
  it("collapses severity and status spellings", () => {
    expect(normaliseSeverity("High")).toBe("high");
    expect(normaliseSeverity("Info")).toBe("informational");
    expect(normaliseSeverity(null)).toBe("medium");
    expect(normaliseStatus("InProgress")).toBe("active");
    expect(normaliseStatus("FalsePositive")).toBe("false_positive");
  });

  it("parses Graph timestamps with 7 fractional digits", () => {
    expect(parseDate("2026-08-16T09:45:00.1234567Z")).toBe("2026-08-16T09:45:00.123Z");
    expect(parseDate("not a date")).toBeUndefined();
  });

  it("normalises a Sentinel incident", async () => {
    const alert = await normaliseSentinelIncident(
      {
        name: "abc",
        properties: {
          title: "Multiple failed sign-ins",
          severity: "High",
          status: "Active",
          incidentNumber: 4212,
          createdTimeUtc: "2026-08-16T09:00:00Z",
          owner: { assignedTo: "soc@example.test" },
        },
      },
      { customerId: "customer-a" },
    );
    expect(alert.alertId).toBe("4212");
    expect(alert.severity).toBe("high");
    expect(alert.status).toBe("active");
    expect(alert.assignedTo).toBe("soc@example.test");
    expect(alert.documentId).toHaveLength(64);
  });

  it("extracts Defender evidence observables", () => {
    const observables = collectObservables([
      {
        evidence: [
          { "@odata.type": "#microsoft.graph.security.deviceEvidence", deviceDnsName: "wks-01" },
          { "@odata.type": "#microsoft.graph.security.ipEvidence", ipAddress: "203.0.113.44" },
          { "@odata.type": "#microsoft.graph.security.fileEvidence", fileDetails: { sha256: "f".repeat(64) } },
          { "@odata.type": "#microsoft.graph.security.unknownEvidence", junk: true },
        ],
      },
    ]);
    expect(observables).toContain("wks-01");
    expect(observables).toContain("203.0.113.44");
    expect(observables).toHaveLength(3);
  });

  it("normalises a Defender incident with its observables", async () => {
    const alert = await normaliseDefenderIncident(
      {
        id: "inc-99",
        displayName: "Ransomware activity",
        severity: "high",
        status: "active",
        lastUpdateDateTime: "2026-08-16T09:45:00.1234567Z",
        alerts: [
          {
            evidence: [{ "@odata.type": "#microsoft.graph.security.deviceEvidence", deviceDnsName: "srv-fs-01" }],
          },
        ],
      },
      {},
    );
    expect(alert.sourceSystem).toBe("defender");
    expect(alert.linkedIocs).toEqual(["srv-fs-01"]);
    expect(alert.updatedAt).toBeTruthy();
  });
});

// The MalwareBazaar CSV export pads its separators and quotes every field. The
// sample below is a trimmed copy of a real response, header comments included.
const MALWAREBAZAAR_CSV = `################################################################
# MalwareBazaar recent malware samples (CSV)                   #
################################################################
#
# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature"
"2026-08-17 10:03:52", "859de3cf69bdc175a91c150ecc23c825bb38d999c6ef4e17955a9a78fa139943", "f060577086b62fa9df2ce231f2221291", "af038b12ca0d58d24556bb81b6bdb549a7420c00", "threatcat_ch", "invoice.exe", "exe", "application/x-dosexec", "AgentTesla"
"2026-08-17 09:52:30", "bc4bfc479321f0ec2785e1488ed5421ab3f540fe55f4943748e49b1e6030fdeb", "c90cfe92b30a060a62e271a8d0b9de3b", "dd7baeea71b4f30f37f5e747151bd6d7c7b0e315", "aachum", "composer.php", "exe", "application/x-dosexec", "n/a"
`;

describe("keyless sources", () => {
  it("parses the MalwareBazaar CSV export into sha256 indicators", () => {
    const parsed = parseMalwareBazaarCsv(MALWAREBAZAAR_CSV);

    expect(parsed).toHaveLength(2);
    expect(parsed[0].value).toBe("859de3cf69bdc175a91c150ecc23c825bb38d999c6ef4e17955a9a78fa139943");
    expect(parsed[0].description).toContain("invoice.exe");
    expect(parsed[0].description).toContain("AgentTesla");
    expect(parsed[0].reference).toBe(`https://bazaar.abuse.ch/sample/${parsed[0].value}/`);
    expect(parsed[0].firstSeen).toBe("2026-08-17T10:03:52.000Z");
    expect(parsed[0].tags).toEqual(["signature:AgentTesla"]);
  });

  it("drops the placeholder signature rather than tagging with it", () => {
    const parsed = parseMalwareBazaarCsv(MALWAREBAZAAR_CSV);

    expect(parsed[1].tags).toBeUndefined();
    expect(parsed[1].description).not.toContain("n/a");
  });

  it("returns nothing for a body that is only comments", () => {
    expect(parseMalwareBazaarCsv("# only comments\n#\n")).toEqual([]);
  });

  it("accepts md5, sha1 and sha256 hash lines and lowercases them", () => {
    const text = [
      "# ThreatView MD5 feed",
      "0008D8B7CEB7B1CD9FA3CD596FE8AB3B",
      "af038b12ca0d58d24556bb81b6bdb549a7420c00",
      "859de3cf69bdc175a91c150ecc23c825bb38d999c6ef4e17955a9a78fa139943",
      "not-a-hash",
      "zzz8d8b7ceb7b1cd9fa3cd596fe8ab3b",
      "1234",
    ].join("\n");

    expect(parseHashLines(text).map((i) => i.value)).toEqual([
      "0008d8b7ceb7b1cd9fa3cd596fe8ab3b",
      "af038b12ca0d58d24556bb81b6bdb549a7420c00",
      "859de3cf69bdc175a91c150ecc23c825bb38d999c6ef4e17955a9a78fa139943",
    ]);
  });

  it("rejects unroutable addresses that public IP lists carry", () => {
    // ThreatView's IP list really does contain entries like 0.0.0.2.
    const text = ["0.0.0.2", "0.1.0.0", "10.1.2.3", "192.168.1.10", "127.0.0.1", "169.254.1.1", "224.0.0.1", "45.83.64.1"].join(
      "\n",
    );

    expect(parseIpLines(text).map((i) => i.value)).toEqual(["45.83.64.1"]);
    expect(parseIpsum("10.0.0.1\t7\n45.83.64.1\t9\n").map((i) => i.value)).toEqual(["45.83.64.1"]);
  });

  it("keeps documentation ranges, which every example in this repo uses", () => {
    expect(isPublicIpv4("203.0.113.10")).toBe(true);
    expect(isPublicIpv4("198.51.100.7")).toBe(true);
  });

  it("still has a source of file hashes with no abuse.ch key", () => {
    // Before the keyless MalwareBazaar export and the ThreatView hash list were
    // added, hashes came only from key-gated feeds, so a fresh deploy left the
    // file indicator-match rule with nothing to match on.
    const names = enabledFeeds({}, "")
      .filter((f) => f.indicatorType === "file")
      .map((f) => f.name);

    expect(names.length).toBeGreaterThan(0);
  });
});
