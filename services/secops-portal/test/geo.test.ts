import { describe, expect, it, vi } from "vitest";
import { extractHost, isIpAddress, resolveHostToIp, locateIndicator } from "../src/geo";
import { FakeD1 } from "./fake-d1";

const db = () => new FakeD1() as unknown as D1Database;

/** Minimal stand-in for the two upstreams geo.ts talks to: Cloudflare DoH and the geo provider. */
function fakeFetch(routes: Record<string, unknown>, onCall?: (url: string) => void): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    const url = String(input);
    onCall?.(url);
    const key = Object.keys(routes).find((k) => url.includes(k));
    if (!key) return new Response("not found", { status: 404 });
    return new Response(JSON.stringify(routes[key]), { status: 200, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;
}

describe("extractHost", () => {
  it("takes a bare IP as-is", () => {
    expect(extractHost("185.220.101.4", "ip-dst")).toBe("185.220.101.4");
  });

  it("pulls the hostname out of a URL -- URLhaus indicators are URL-shaped", () => {
    expect(extractHost("http://evil.example.com/payload.bin", "url")).toBe("evil.example.com");
    expect(extractHost("https://evil.example.com:8443/x", "url")).toBe("evil.example.com");
  });

  it("handles a host with a path but no scheme", () => {
    expect(extractHost("evil.example.com/malware", "url")).toBe("evil.example.com");
  });

  it("returns null for a hash -- it has no location, so don't imply one", () => {
    expect(extractHost("d41d8cd98f00b204e9800998ecf8427e", "md5-hash")).toBeNull();
    expect(extractHost("abc123", "sha256")).toBeNull();
  });

  it("returns null for junk rather than guessing", () => {
    expect(extractHost("", "url")).toBeNull();
    expect(extractHost("not a host", "url")).toBeNull();
  });
});

describe("isIpAddress", () => {
  it("distinguishes IPs from hostnames", () => {
    expect(isIpAddress("8.8.8.8")).toBe(true);
    expect(isIpAddress("example.com")).toBe(false);
  });
});

describe("resolveHostToIp", () => {
  it("returns the first A record", async () => {
    const f = fakeFetch({ "cloudflare-dns.com": { Answer: [{ type: 5, data: "cname.example." }, { type: 1, data: "93.184.216.34" }] } });
    expect(await resolveHostToIp("example.com", f)).toBe("93.184.216.34");
  });

  it("returns null when nothing resolves -- an unresolvable domain is an ordinary outcome", async () => {
    const f = fakeFetch({ "cloudflare-dns.com": { Answer: [] } });
    expect(await resolveHostToIp("nx.example.com", f)).toBeNull();
  });

  it("returns null rather than throwing when DoH errors", async () => {
    const f = (async () => {
      throw new Error("network down");
    }) as unknown as typeof fetch;
    expect(await resolveHostToIp("example.com", f)).toBeNull();
  });
});

describe("locateIndicator", () => {
  const geo = { latitude: 51.5074, longitude: -0.1278, countryName: "United Kingdom", cityName: "London" };

  it("locates a bare IP without a DNS lookup", async () => {
    const seen: string[] = [];
    const f = fakeFetch({ "freeipapi.com": geo }, (u) => seen.push(u));
    const result = await locateIndicator(db(), { value: "8.8.8.8", indicator_type: "ip-dst" }, { fetchImpl: f });
    expect(result).toMatchObject({ ip: "8.8.8.8", lat: 51.5074, lng: -0.1278, country: "United Kingdom", city: "London" });
    expect(seen.some((u) => u.includes("cloudflare-dns"))).toBe(false);
  });

  it("resolves a domain first, then locates the resulting IP", async () => {
    const f = fakeFetch({ "cloudflare-dns.com": { Answer: [{ type: 1, data: "93.184.216.34" }] }, "freeipapi.com": geo });
    const result = await locateIndicator(db(), { value: "http://example.com/x", indicator_type: "url" }, { fetchImpl: f });
    expect(result?.ip).toBe("93.184.216.34");
  });

  it("caches by IP so a second lookup doesn't hit the provider again", async () => {
    const database = db();
    let providerCalls = 0;
    const f = fakeFetch({ "freeipapi.com": geo }, (u) => {
      if (u.includes("freeipapi.com")) providerCalls++;
    });
    const first = await locateIndicator(database, { value: "8.8.8.8", indicator_type: "ip-dst" }, { fetchImpl: f });
    const second = await locateIndicator(database, { value: "8.8.8.8", indicator_type: "ip-dst" }, { fetchImpl: f });
    expect(providerCalls).toBe(1);
    expect(first?.cached).toBe(false);
    expect(second?.cached).toBe(true);
  });

  it("treats 0,0 as unlocatable -- Null Island is a provider's way of saying it doesn't know", async () => {
    const f = fakeFetch({ "freeipapi.com": { latitude: 0, longitude: 0 } });
    expect(await locateIndicator(db(), { value: "8.8.8.8", indicator_type: "ip-dst" }, { fetchImpl: f })).toBeNull();
  });

  it("returns null for a hash instead of inventing a position", async () => {
    const f = fakeFetch({ "freeipapi.com": geo });
    expect(await locateIndicator(db(), { value: "d41d8cd98f00b204e9800998ecf8427e", indicator_type: "md5-hash" }, { fetchImpl: f })).toBeNull();
  });

  it("returns null when the provider fails, rather than throwing", async () => {
    const f = (async () => new Response("boom", { status: 500 })) as unknown as typeof fetch;
    expect(await locateIndicator(db(), { value: "8.8.8.8", indicator_type: "ip-dst" }, { fetchImpl: f })).toBeNull();
  });

  it("honours a custom provider URL so the source can be swapped without a code change", async () => {
    const seen: string[] = [];
    const f = fakeFetch({ "geo.internal": geo }, (u) => seen.push(u));
    const result = await locateIndicator(
      db(),
      { value: "8.8.8.8", indicator_type: "ip-dst" },
      { fetchImpl: f, geoipUrl: "https://geo.internal/lookup" }
    );
    expect(result?.provider).toBe("geo.internal");
    expect(seen.some((u) => u.startsWith("https://geo.internal/lookup/"))).toBe(true);
  });
});
