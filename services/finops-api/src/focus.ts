export const SUPPORTED_FOCUS_VERSIONS = ["1.2", "1.3", "1.4"] as const;
export type FocusVersion = (typeof SUPPORTED_FOCUS_VERSIONS)[number];

/**
 * The subset of the FOCUS Cost and Usage dataset consumed by Basyrix today.
 * Additional FOCUS columns are preserved by callers but are intentionally not
 * required by this ingestion profile. This is not a full FOCUS conformance
 * validator.
 */
export interface FocusCostUsageRecord {
  BillingAccountId: string;
  BillingAccountName?: string | null;
  BillingCurrency: string;
  BilledCost: number;
  ChargeCategory: string;
  ChargeDescription?: string | null;
  ChargePeriodEnd: string;
  ChargePeriodStart: string;
  EffectiveCost: number;
  HostProviderName?: string | null;
  ListCost?: number | null;
  RegionId?: string | null;
  RegionName?: string | null;
  ResourceId?: string | null;
  ResourceName?: string | null;
  ResourceType?: string | null;
  ServiceCategory?: string | null;
  ServiceName: string;
  ServiceProviderName?: string | null;
  SubAccountId?: string | null;
  SubAccountName?: string | null;
  Tags?: Record<string, unknown> | null;
  [column: string]: unknown;
}

export interface FocusDecisionContext {
  focus_version: FocusVersion;
  source_provider: string;
  billing_account_id: string;
  billing_account_name: string | null;
  sub_account_id: string | null;
  sub_account_name: string | null;
  billing_currency: string;
  charge_category: string;
  charge_description: string | null;
  charge_period_start: string;
  charge_period_end: string;
  service_name: string;
  service_category: string | null;
  resource_id: string | null;
  resource_name: string | null;
  resource_type: string | null;
  region_id: string | null;
  region_name: string | null;
  billed_cost: number;
  effective_cost: number;
  list_cost: number | null;
  discount_amount: number | null;
  discount_rate: number | null;
  owner_present: boolean;
  owner: string | null;
  tag_keys: string[];
  tags: Record<string, string>;
}

export interface FocusBatchSummary {
  total_effective_cost_by_currency: Record<string, number>;
  total_billed_cost_by_currency: Record<string, number>;
  providers: string[];
  unowned_record_count: number;
}

export interface FocusBatchResult {
  focus_version: FocusVersion;
  record_count: number;
  records: FocusDecisionContext[];
  summary: FocusBatchSummary;
}

export class FocusValidationError extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(issues.join("; "));
    this.name = "FocusValidationError";
    this.issues = issues;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRequiredString(source: Record<string, unknown>, key: string, issues: string[]): string | null {
  const value = source[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    issues.push(`${key}: required non-empty string`);
    return null;
  }
  return value.trim();
}

function asOptionalString(source: Record<string, unknown>, key: string, issues: string[]): string | null {
  const value = source[key];
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") {
    issues.push(`${key}: must be a string or null when supplied`);
    return null;
  }
  return value.trim() || null;
}

function asRequiredNumber(source: Record<string, unknown>, key: string, issues: string[]): number | null {
  const value = source[key];
  if (typeof value !== "number" || !Number.isFinite(value)) {
    issues.push(`${key}: required finite number`);
    return null;
  }
  return value;
}

function asOptionalNumber(source: Record<string, unknown>, key: string, issues: string[]): number | null {
  const value = source[key];
  if (value === undefined || value === null) return null;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    issues.push(`${key}: must be a finite number or null when supplied`);
    return null;
  }
  return value;
}

function normalizeTagKey(key: string): string {
  return key.trim().toLowerCase();
}

function ownerLookupKey(key: string): string {
  return key.replace(/[^a-z0-9]/g, "");
}

const OWNER_TAG_KEYS = new Set(["owner", "costowner", "resourceowner", "serviceowner", "applicationowner", "team"]);

function normalizeTags(value: unknown, issues: string[]): Record<string, string> {
  if (value === undefined || value === null) return {};
  if (!isRecord(value)) {
    issues.push("Tags: must be an object when supplied");
    return {};
  }

  const tags: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(value)) {
    const key = normalizeTagKey(rawKey);
    if (!key || rawValue === undefined || rawValue === null) continue;
    if (!["string", "number", "boolean"].includes(typeof rawValue)) {
      issues.push(`Tags.${rawKey}: value must be a string, number, boolean, or null`);
      continue;
    }
    const normalizedValue = String(rawValue).trim();
    if (normalizedValue) tags[key] = normalizedValue;
  }
  return tags;
}

function findOwner(tags: Record<string, string>): string | null {
  for (const [key, value] of Object.entries(tags)) {
    if (OWNER_TAG_KEYS.has(ownerLookupKey(key)) && value) return value;
  }
  return null;
}

function round(value: number): number {
  return Math.round((value + Number.EPSILON) * 1_000_000) / 1_000_000;
}

function parseFocusVersion(version: string): FocusVersion {
  if (!SUPPORTED_FOCUS_VERSIONS.includes(version as FocusVersion)) {
    throw new FocusValidationError([
      `focus_version '${version}' is unsupported; expected one of ${SUPPORTED_FOCUS_VERSIONS.join(", ")}`,
    ]);
  }
  return version as FocusVersion;
}

export function normalizeFocusRecord(record: unknown, version: string): FocusDecisionContext {
  const focusVersion = parseFocusVersion(version);
  if (!isRecord(record)) throw new FocusValidationError(["record must be a JSON object"]);

  const issues: string[] = [];
  const billingAccountId = asRequiredString(record, "BillingAccountId", issues);
  const billingAccountName = asOptionalString(record, "BillingAccountName", issues);
  const billingCurrency = asRequiredString(record, "BillingCurrency", issues);
  const billedCost = asRequiredNumber(record, "BilledCost", issues);
  const chargeCategory = asRequiredString(record, "ChargeCategory", issues);
  const chargeDescription = asOptionalString(record, "ChargeDescription", issues);
  const chargePeriodStart = asRequiredString(record, "ChargePeriodStart", issues);
  const chargePeriodEnd = asRequiredString(record, "ChargePeriodEnd", issues);
  const effectiveCost = asRequiredNumber(record, "EffectiveCost", issues);
  const listCost = asOptionalNumber(record, "ListCost", issues);
  const serviceName = asRequiredString(record, "ServiceName", issues);
  const serviceCategory = asOptionalString(record, "ServiceCategory", issues);
  const serviceProviderName = asOptionalString(record, "ServiceProviderName", issues);
  const hostProviderName = asOptionalString(record, "HostProviderName", issues);
  const subAccountId = asOptionalString(record, "SubAccountId", issues);
  const subAccountName = asOptionalString(record, "SubAccountName", issues);
  const resourceId = asOptionalString(record, "ResourceId", issues);
  const resourceName = asOptionalString(record, "ResourceName", issues);
  const resourceType = asOptionalString(record, "ResourceType", issues);
  const regionId = asOptionalString(record, "RegionId", issues);
  const regionName = asOptionalString(record, "RegionName", issues);
  const tags = normalizeTags(record.Tags, issues);

  const startMs = chargePeriodStart ? Date.parse(chargePeriodStart) : Number.NaN;
  const endMs = chargePeriodEnd ? Date.parse(chargePeriodEnd) : Number.NaN;
  if (chargePeriodStart && !Number.isFinite(startMs)) issues.push("ChargePeriodStart: must be an ISO-8601 timestamp");
  if (chargePeriodEnd && !Number.isFinite(endMs)) issues.push("ChargePeriodEnd: must be an ISO-8601 timestamp");
  if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs <= startMs) {
    issues.push("ChargePeriodEnd: must be later than ChargePeriodStart");
  }

  if (issues.length > 0) throw new FocusValidationError(issues);

  const owner = findOwner(tags);
  const discountAmount = listCost === null ? null : round(Math.max(0, listCost - effectiveCost!));
  const discountRate = listCost !== null && listCost > 0 && discountAmount !== null ? round(discountAmount / listCost) : null;

  return {
    focus_version: focusVersion,
    source_provider: serviceProviderName ?? hostProviderName ?? "unknown",
    billing_account_id: billingAccountId!,
    billing_account_name: billingAccountName,
    sub_account_id: subAccountId,
    sub_account_name: subAccountName,
    billing_currency: billingCurrency!,
    charge_category: chargeCategory!,
    charge_description: chargeDescription,
    charge_period_start: chargePeriodStart!,
    charge_period_end: chargePeriodEnd!,
    service_name: serviceName!,
    service_category: serviceCategory,
    resource_id: resourceId,
    resource_name: resourceName,
    resource_type: resourceType,
    region_id: regionId,
    region_name: regionName,
    billed_cost: billedCost!,
    effective_cost: effectiveCost!,
    list_cost: listCost,
    discount_amount: discountAmount,
    discount_rate: discountRate,
    owner_present: owner !== null,
    owner,
    tag_keys: Object.keys(tags).sort(),
    tags,
  };
}

export function normalizeFocusBatch(records: unknown, version: string, maxRecords = 1_000): FocusBatchResult {
  const focusVersion = parseFocusVersion(version);
  if (!Array.isArray(records)) throw new FocusValidationError(["records must be an array"]);
  if (records.length === 0) throw new FocusValidationError(["records must contain at least one row"]);
  if (records.length > maxRecords) {
    throw new FocusValidationError([`records exceeds the ${maxRecords}-row request limit`]);
  }

  const normalized = records.map((record, index) => {
    try {
      return normalizeFocusRecord(record, focusVersion);
    } catch (error) {
      if (error instanceof FocusValidationError) {
        throw new FocusValidationError(error.issues.map((issue) => `records[${index}].${issue}`));
      }
      throw error;
    }
  });

  const totalEffectiveCostByCurrency: Record<string, number> = {};
  const totalBilledCostByCurrency: Record<string, number> = {};
  const providers = new Set<string>();
  let unownedRecordCount = 0;

  for (const record of normalized) {
    totalEffectiveCostByCurrency[record.billing_currency] = round(
      (totalEffectiveCostByCurrency[record.billing_currency] ?? 0) + record.effective_cost
    );
    totalBilledCostByCurrency[record.billing_currency] = round(
      (totalBilledCostByCurrency[record.billing_currency] ?? 0) + record.billed_cost
    );
    providers.add(record.source_provider);
    if (!record.owner_present) unownedRecordCount += 1;
  }

  return {
    focus_version: focusVersion,
    record_count: normalized.length,
    records: normalized,
    summary: {
      total_effective_cost_by_currency: Object.fromEntries(
        Object.entries(totalEffectiveCostByCurrency).sort(([left], [right]) => left.localeCompare(right))
      ),
      total_billed_cost_by_currency: Object.fromEntries(
        Object.entries(totalBilledCostByCurrency).sort(([left], [right]) => left.localeCompare(right))
      ),
      providers: [...providers].sort(),
      unowned_record_count: unownedRecordCount,
    },
  };
}
