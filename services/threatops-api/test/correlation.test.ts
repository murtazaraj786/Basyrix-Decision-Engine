import { afterEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env";
import { correlateLeakedCredential } from "../src/correlation/entra-signin";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

const GRAPH_ENV: Env = {
  AUDIT_DB: {} as D1Database,
  AZURE_GRAPH_TENANT_ID: "tenant-guid",
  AZURE_GRAPH_CLIENT_ID: "client-guid",
  AZURE_GRAPH_CLIENT_SECRET: "secret",
} as Env;

describe("correlateLeakedCredential", () => {
  it("is a documented no-op when Azure Graph credentials are not configured", async () => {
    const result = await correlateLeakedCredential({ AUDIT_DB: {} as D1Database } as Env, "jane@acme.example", new Date().toISOString());
    expect(result.checked).toBe(false);
    expect(result.reason).toMatch(/not configured/);
  });

  it("trusts Entra's own native risk detection (riskEventTypes_v2) when present", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (String(url).includes("oauth2/v2.0/token")) return jsonResponse({ access_token: "fake-token" });
      return jsonResponse({
        value: [
          { id: "s1", createdDateTime: "2026-01-01T00:00:00Z", ipAddress: "1.2.3.4", riskEventTypes_v2: ["unlikelyTravel"] },
        ],
      });
    }));

    const result = await correlateLeakedCredential(GRAPH_ENV, "jane@acme.example", "2026-01-01T00:00:00Z");
    expect(result.checked).toBe(true);
    expect(result.detection_tier).toBe("entra_native_risk_detection");
    expect(result.impossible_travel_detected).toBe(true);
    expect(result.matched_signin_ids).toEqual(["s1"]);
  });

  it("falls back to geo-velocity when no native risk signal is present", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (String(url).includes("oauth2/v2.0/token")) return jsonResponse({ access_token: "fake-token" });
      return jsonResponse({
        value: [
          {
            id: "s1",
            createdDateTime: "2026-01-01T00:00:00Z",
            ipAddress: "1.2.3.4",
            riskEventTypes_v2: [],
            location: { geoCoordinates: { latitude: 40.7128, longitude: -74.006 } }, // New York
          },
          {
            id: "s2",
            createdDateTime: "2026-01-01T00:05:00Z", // 5 minutes later
            ipAddress: "5.6.7.8",
            riskEventTypes_v2: [],
            location: { geoCoordinates: { latitude: 35.6762, longitude: 139.6503 } }, // Tokyo -- impossible in 5 minutes
          },
        ],
      });
    }));

    const result = await correlateLeakedCredential(GRAPH_ENV, "jane@acme.example", "2026-01-01T00:00:00Z");
    expect(result.detection_tier).toBe("geo_velocity_fallback");
    expect(result.impossible_travel_detected).toBe(true);
    expect(result.matched_signin_ids).toEqual(["s2"]);
  });

  it("reports clean when sign-ins are geographically consistent with elapsed time", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (String(url).includes("oauth2/v2.0/token")) return jsonResponse({ access_token: "fake-token" });
      return jsonResponse({
        value: [
          { id: "s1", createdDateTime: "2026-01-01T00:00:00Z", ipAddress: "1.2.3.4", riskEventTypes_v2: [], location: { geoCoordinates: { latitude: 40.7128, longitude: -74.006 } } },
          { id: "s2", createdDateTime: "2026-01-01T08:00:00Z", ipAddress: "1.2.3.5", riskEventTypes_v2: [], location: { geoCoordinates: { latitude: 40.73, longitude: -74.0 } } },
        ],
      });
    }));

    const result = await correlateLeakedCredential(GRAPH_ENV, "jane@acme.example", "2026-01-01T00:00:00Z");
    expect(result.impossible_travel_detected).toBe(false);
    expect(result.risk_signals_detected).toEqual([]);
  });

  it("surfaces a Graph token failure as a thrown error rather than a false-negative result", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("unauthorized", { status: 401 })));
    await expect(correlateLeakedCredential(GRAPH_ENV, "jane@acme.example", "2026-01-01T00:00:00Z")).rejects.toThrow(/token request failed/);
  });
});
