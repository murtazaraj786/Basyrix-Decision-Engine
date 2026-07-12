import { describe, expect, it } from "vitest";
import {
  normalizeAzureFocusBatch,
  normalizeAzureFocusRecord,
  normalizeGcpFocusBatch,
  normalizeGcpFocusRecord,
} from "../src/focus-adapters";
import { FocusValidationError } from "../src/focus";

const BASE = {
  BillingAccountId: "billing-123",
  BillingCurrency: "USD",
  BilledCost: "80.5",
  ChargeCategory: "Usage",
  ChargePeriodEnd: "2026-07-02T00:00:00Z",
  ChargePeriodStart: "2026-07-01T00:00:00Z",
  EffectiveCost: "75.25",
  ListCost: "100",
  ServiceName: "Compute",
  ResourceId: "resource-1",
};

describe("Azure FOCUS adapter", () => {
  it("normalizes Azure CSV-shaped numeric strings and JSON tags", () => {
    const result = normalizeAzureFocusRecord(
      {
        ...BASE,
        ProviderName: "Microsoft",
        SubAccountId: "subscription-123",
        Tags: JSON.stringify({ Owner: "azure-platform", Environment: "prod" }),
      },
      "1.2"
    );

    expect(result.source_provider).toBe("Microsoft");
    expect(result.sub_account_id).toBe("subscription-123");
    expect(result.billed_cost).toBe(80.5);
    expect(result.effective_cost).toBe(75.25);
    expect(result.owner).toBe("azure-platform");
    expect(result.tags.environment).toBe("prod");
  });

  it("defaults the source provider for an Azure adapter request", () => {
    const result = normalizeAzureFocusRecord({ ...BASE, Tags: {} }, "1.2");
    expect(result.source_provider).toBe("Microsoft Azure");
  });

  it("rejects malformed Azure tag JSON", () => {
    expect(() => normalizeAzureFocusRecord({ ...BASE, Tags: "{not-json" }, "1.2")).toThrow(
      FocusValidationError
    );
  });

  it("returns an adapter-labelled currency-safe batch", () => {
    const result = normalizeAzureFocusBatch(
      [
        { ...BASE, BillingCurrency: "USD", Tags: "{}" },
        { ...BASE, BillingCurrency: "GBP", BilledCost: "10", EffectiveCost: "10", Tags: "{}" },
      ],
      "1.2"
    );
    expect(result.adapter).toBe("azure-cost-management");
    expect(result.summary.total_effective_cost_by_currency).toEqual({ GBP: 10, USD: 75.25 });
  });
});

describe("GCP FOCUS adapter", () => {
  it("normalizes BigQuery NUMERIC strings and ownership from repeated tag records", () => {
    const result = normalizeGcpFocusRecord(
      {
        ...BASE,
        ProviderName: "Google Cloud",
        SubAccountId: "project-123",
        x_Tags: [{ Key: "Owner", Value: "gcp-platform", x_Inherited: false }],
        x_Labels: [{ Key: "environment", Value: "production" }],
      },
      "1.2"
    );

    expect(result.source_provider).toBe("Google Cloud");
    expect(result.sub_account_id).toBe("project-123");
    expect(result.effective_cost).toBe(75.25);
    expect(result.owner).toBe("gcp-platform");
    expect(result.tags.environment).toBe("production");
  });

  it("uses direct resource labels before project labels with the same key", () => {
    const result = normalizeGcpFocusRecord(
      {
        ...BASE,
        x_Labels: [{ key: "owner", value: "resource-owner" }],
        x_ProjectLabels: [{ key: "owner", value: "project-owner" }],
      },
      "1.2"
    );
    expect(result.owner).toBe("resource-owner");
  });

  it("defaults the source provider for a GCP adapter request", () => {
    const result = normalizeGcpFocusRecord({ ...BASE }, "1.2");
    expect(result.source_provider).toBe("Google Cloud");
  });

  it("rejects malformed repeated label structures", () => {
    expect(() => normalizeGcpFocusRecord({ ...BASE, x_Labels: { owner: "team" } }, "1.2")).toThrow(
      FocusValidationError
    );
  });

  it("returns an adapter-labelled batch and counts unowned records", () => {
    const result = normalizeGcpFocusBatch(
      [
        { ...BASE, x_Tags: [{ Key: "Owner", Value: "team-a" }] },
        { ...BASE, ResourceId: "resource-2", BilledCost: "5", EffectiveCost: "5" },
      ],
      "1.2"
    );
    expect(result.adapter).toBe("gcp-bigquery");
    expect(result.summary.providers).toEqual(["Google Cloud"]);
    expect(result.summary.unowned_record_count).toBe(1);
  });
});
