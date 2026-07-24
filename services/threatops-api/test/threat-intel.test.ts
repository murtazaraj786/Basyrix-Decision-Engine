import { describe, expect, it } from "vitest";
import { matchAssets, scoreRisk, type Asset, type RiskFactors } from "../src/threat-intel";

function asset(overrides: Partial<Asset> = {}): Asset {
  return {
    id: "a1",
    tenant_id: "tenant-a",
    type: "domain",
    value: "acme.example",
    criticality: "high",
    tags: [],
    added_at: new Date().toISOString(),
    ...overrides,
  };
}

describe("matchAssets", () => {
  it("matches when the asset value appears as a substring, case-insensitively", () => {
    const assets = [asset({ value: "Acme.Example" })];
    expect(matchAssets("leaked login: user@acme.example", assets)).toHaveLength(1);
  });

  it("does not match an unrelated asset", () => {
    const assets = [asset({ value: "unrelated-corp.example" })];
    expect(matchAssets("leaked login: user@acme.example", assets)).toHaveLength(0);
  });

  it("ignores assets with an empty value rather than matching everything", () => {
    const assets = [asset({ value: "" })];
    expect(matchAssets("anything at all", assets)).toHaveLength(0);
  });

  it("matches multiple assets against the same finding text", () => {
    const assets = [asset({ id: "a1", value: "acme.example" }), asset({ id: "a2", type: "brand", value: "AcmeCorp" })];
    expect(matchAssets("AcmeCorp employee leaked at acme.example", assets).map((a) => a.id).sort()).toEqual(["a1", "a2"]);
  });
});

describe("scoreRisk", () => {
  const baseFactors: RiskFactors = {
    exposure: 0.5,
    exploitability: 0.5,
    credential_sensitivity: 0.5,
    business_criticality: 0.5,
    attack_surface: 0.5,
    threat_actor_reputation: 0.5,
    known_exploitation: false,
    recency_days: 15,
  };

  it("scores a maximally severe, fresh, actively-exploited finding as Emergency", () => {
    const result = scoreRisk({
      exposure: 1,
      exploitability: 1,
      credential_sensitivity: 1,
      business_criticality: 1,
      attack_surface: 1,
      threat_actor_reputation: 1,
      known_exploitation: true,
      recency_days: 0,
    });
    expect(result.score).toBe(100);
    expect(result.tier).toBe("emergency");
  });

  it("scores a minimally severe finding as Low", () => {
    const result = scoreRisk({
      exposure: 0,
      exploitability: 0,
      credential_sensitivity: 0,
      business_criticality: 0,
      attack_surface: 0,
      threat_actor_reputation: 0,
      known_exploitation: false,
      recency_days: 90,
    });
    expect(result.score).toBe(0);
    expect(result.tier).toBe("low");
  });

  it("is monotonic: raising business_criticality never lowers the score", () => {
    const low = scoreRisk({ ...baseFactors, business_criticality: 0.1 });
    const high = scoreRisk({ ...baseFactors, business_criticality: 0.9 });
    expect(high.score).toBeGreaterThan(low.score);
  });

  it("decays the recency contribution to zero once older than the 30-day window", () => {
    const recent = scoreRisk({ ...baseFactors, recency_days: 0 });
    const stale = scoreRisk({ ...baseFactors, recency_days: 30 });
    const veryStale = scoreRisk({ ...baseFactors, recency_days: 365 });
    expect(recent.score).toBeGreaterThan(stale.score);
    expect(stale.score).toBe(veryStale.score);
  });

  it("known_exploitation adds a flat bonus without exceeding 100", () => {
    const withoutKev = scoreRisk({ ...baseFactors, exposure: 1, exploitability: 1, credential_sensitivity: 1, business_criticality: 1, attack_surface: 1, threat_actor_reputation: 1, recency_days: 0, known_exploitation: false });
    const withKev = scoreRisk({ ...baseFactors, exposure: 1, exploitability: 1, credential_sensitivity: 1, business_criticality: 1, attack_surface: 1, threat_actor_reputation: 1, recency_days: 0, known_exploitation: true });
    expect(withKev.score).toBeGreaterThanOrEqual(withoutKev.score);
    expect(withKev.score).toBeLessThanOrEqual(100);
  });

  it("clamps out-of-range factor inputs instead of producing an invalid score", () => {
    const result = scoreRisk({ ...baseFactors, exposure: 5, business_criticality: -3 });
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.score).toBeLessThanOrEqual(100);
  });
});
