import { describe, expect, it } from "vitest";
import {
  FocusValidationError,
  normalizeFocusBatch,
  normalizeFocusRecord,
  type FocusCostUsageRecord,
} from "../src/focus";

const BASE_RECORD: FocusCostUsageRecord = {
  BillingAccountId: "payer-123",
  BillingCurrency: "USD",
  BilledCost: 80,
  ChargeCategory: "Usage",
  ChargePeriodEnd: "2026-07-02T00:00:00Z",
  ChargePeriodStart: "2026-07-01T00:00:00Z",
  EffectiveCost: 80,
  ListCost: 100,
  ServiceName: "Amazon Elastic Compute Cloud",
  ServiceProviderName: "AWS",
  SubAccountId: "account-456",
  ResourceId: "i-0123456789abcdef0",
  ResourceName: "build-runner",
  ResourceType: "EC2 Instance",
  RegionId: "eu-west-2",
  Tags: { Owner: "platform-team", Environment: "dev" },
};

describe("normalizeFocusRecord", () => {
  it("normalizes a FOCUS 1.2 AWS cost-and-usage row into decision context", () => {
    const result = normalizeFocusRecord(BASE_RECORD, "1.2");

    expect(result.focus_version).toBe("1.2");
    expect(result.source_provider).toBe("AWS");
    expect(result.resource_id).toBe("i-0123456789abcdef0");
    expect(result.effective_cost).toBe(80);
    expect(result.discount_amount).toBe(20);
    expect(result.discount_rate).toBe(0.2);
    expect(result.owner_present).toBe(true);
    expect(result.owner).toBe("platform-team");
    expect(result.tags).toEqual({ owner: "platform-team", environment: "dev" });
  });

  it("accepts the current FOCUS 1.4 version", () => {
    expect(normalizeFocusRecord(BASE_RECORD, "1.4").focus_version).toBe("1.4");
  });

  it("uses HostProviderName when ServiceProviderName is absent", () => {
    const result = normalizeFocusRecord(
      { ...BASE_RECORD, ServiceProviderName: undefined, HostProviderName: "AWS" },
      "1.2"
    );
    expect(result.source_provider).toBe("AWS");
  });

  it("reports an unowned record when no ownership tag is present", () => {
    const result = normalizeFocusRecord(
      { ...BASE_RECORD, Tags: { Environment: "production", CostCenter: "CC-100" } },
      "1.2"
    );
    expect(result.owner_present).toBe(false);
    expect(result.owner).toBeNull();
  });

  it("rejects an unsupported FOCUS version", () => {
    expect(() => normalizeFocusRecord(BASE_RECORD, "1.1" as never)).toThrow(FocusValidationError);
  });

  it("rejects missing fields required by the Basyrix ingestion profile", () => {
    const invalid = { ...BASE_RECORD, EffectiveCost: undefined } as unknown as FocusCostUsageRecord;
    expect(() => normalizeFocusRecord(invalid, "1.2")).toThrow(/EffectiveCost/);
  });

  it("rejects a charge period whose end is not after its start", () => {
    const invalid = {
      ...BASE_RECORD,
      ChargePeriodStart: "2026-07-02T00:00:00Z",
      ChargePeriodEnd: "2026-07-01T00:00:00Z",
    };
    expect(() => normalizeFocusRecord(invalid, "1.2")).toThrow(/ChargePeriodEnd/);
  });
});

describe("normalizeFocusBatch", () => {
  it("returns normalized rows and a currency-safe summary", () => {
    const result = normalizeFocusBatch(
      [BASE_RECORD, { ...BASE_RECORD, ResourceId: "vol-123", EffectiveCost: 25, BilledCost: 25, ListCost: 25 }],
      "1.2"
    );

    expect(result.record_count).toBe(2);
    expect(result.summary.total_effective_cost_by_currency).toEqual({ USD: 105 });
    expect(result.summary.providers).toEqual(["AWS"]);
    expect(result.summary.unowned_record_count).toBe(0);
  });

  it("does not combine unlike currencies", () => {
    const result = normalizeFocusBatch(
      [BASE_RECORD, { ...BASE_RECORD, BillingCurrency: "GBP", EffectiveCost: 10, BilledCost: 10 }],
      "1.2"
    );
    expect(result.summary.total_effective_cost_by_currency).toEqual({ GBP: 10, USD: 80 });
  });
});
