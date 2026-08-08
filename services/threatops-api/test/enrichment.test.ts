import { afterEach, describe, expect, it, vi } from "vitest";
import { lookupKev, _resetKevCacheForTests } from "../src/enrichment/cisa-kev";
import { lookupCve } from "../src/enrichment/nvd";
import { enrichCve, extractCveIds } from "../src/enrichment/cve-enrichment";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  _resetKevCacheForTests();
});

describe("extractCveIds", () => {
  it("extracts and dedupes CVE ids from free text, case-insensitively", () => {
    expect(extractCveIds("Affects cve-2024-12345 and CVE-2024-12345 and CVE-2023-9999")).toEqual(["CVE-2024-12345", "CVE-2023-9999"]);
  });

  it("returns an empty array when no CVE is mentioned", () => {
    expect(extractCveIds("no vulnerability ids here")).toEqual([]);
  });
});

describe("lookupKev (CISA KEV)", () => {
  it("returns null when the CVE is not in the catalog", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ vulnerabilities: [] })));
    expect(await lookupKev("CVE-2024-99999")).toBeNull();
  });

  it("returns the matching entry when the CVE is KEV-listed", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          vulnerabilities: [{ cveID: "CVE-2024-12345", vendorProject: "Acme", product: "Widget", dateAdded: "2024-06-01", shortDescription: "RCE" }],
        })
      )
    );
    const result = await lookupKev("cve-2024-12345");
    expect(result?.vendor_project).toBe("Acme");
  });

  it("caches the catalog across calls within the TTL (one fetch for two lookups)", async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ vulnerabilities: [] }));
    vi.stubGlobal("fetch", fetchMock);
    await lookupKev("CVE-2024-00001");
    await lookupKev("CVE-2024-00002");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe("lookupCve (NVD)", () => {
  it("extracts CVSS score/severity and English description", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2024-12345",
                descriptions: [{ lang: "en", value: "A remote code execution vulnerability." }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
              },
            },
          ],
        })
      )
    );
    const result = await lookupCve("CVE-2024-12345", {});
    expect(result?.cvss_base_score).toBe(9.8);
    expect(result?.cvss_base_severity).toBe("CRITICAL");
  });

  it("returns null when NVD has no record for the CVE", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ vulnerabilities: [] })));
    expect(await lookupCve("CVE-2024-00000", {})).toBeNull();
  });
});

describe("enrichCve", () => {
  it("combines NVD and KEV results, and flags cisa_kev true only when actually KEV-listed", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (String(url).includes("nvd.nist.gov")) {
        return jsonResponse({ vulnerabilities: [{ cve: { id: "CVE-2024-12345", descriptions: [{ lang: "en", value: "desc" }], metrics: {} } }] });
      }
      return jsonResponse({ vulnerabilities: [{ cveID: "CVE-2024-12345", vendorProject: "Acme", product: "Widget", dateAdded: "2024-06-01", shortDescription: "RCE" }] });
    }));
    const result = await enrichCve("CVE-2024-12345", {});
    expect(result.cisa_kev).toBe(true);
    expect(result.description).toBe("desc");
  });

  it("does not fail the whole enrichment when one of the two sources errors", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (String(url).includes("nvd.nist.gov")) return new Response("rate limited", { status: 429 });
      return jsonResponse({ vulnerabilities: [] });
    }));
    const result = await enrichCve("CVE-2024-12345", {});
    expect(result.cisa_kev).toBe(false);
    expect(result.description).toBeNull();
  });
});
