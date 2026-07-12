import {
  FocusValidationError,
  normalizeFocusBatch,
  normalizeFocusRecord,
  type FocusBatchResult,
  type FocusDecisionContext,
} from "./focus";

const NUMERIC_FIELDS = ["BilledCost", "EffectiveCost", "ListCost"] as const;

type AdapterName = "azure-cost-management" | "gcp-bigquery";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function coerceNumericFields(record: Record<string, unknown>, issues: string[]): Record<string, unknown> {
  const prepared = { ...record };
  for (const field of NUMERIC_FIELDS) {
    const value = prepared[field];
    if (value === undefined || value === null || typeof value === "number") continue;
    if (typeof value !== "string" || value.trim() === "") {
      issues.push(`${field}: must be numeric`);
      continue;
    }
    const parsed = Number(value);
    if (!Number.isFinite(parsed)) {
      issues.push(`${field}: must be numeric`);
      continue;
    }
    prepared[field] = parsed;
  }
  return prepared;
}

function parseAzureTags(value: unknown, issues: string[]): unknown {
  if (value === undefined || value === null || isRecord(value)) return value;
  if (typeof value !== "string") {
    issues.push("Tags: Azure FOCUS tags must be a JSON object or JSON string");
    return value;
  }
  const trimmed = value.trim();
  if (!trimmed) return {};
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!isRecord(parsed)) {
      issues.push("Tags: Azure FOCUS JSON must decode to an object");
      return value;
    }
    return parsed;
  } catch {
    issues.push("Tags: Azure FOCUS JSON string is invalid");
    return value;
  }
}

function extractKeyValueRecords(value: unknown, field: string, issues: string[]): Record<string, string> {
  if (value === undefined || value === null) return {};
  if (!Array.isArray(value)) {
    issues.push(`${field}: must be an array of key/value records when supplied`);
    return {};
  }

  const result: Record<string, string> = {};
  value.forEach((entry, index) => {
    if (!isRecord(entry)) {
      issues.push(`${field}[${index}]: must be an object`);
      return;
    }
    const rawKey = entry.Key ?? entry.key;
    const rawValue = entry.Value ?? entry.value;
    if (typeof rawKey !== "string" || rawKey.trim() === "") {
      issues.push(`${field}[${index}].Key: required non-empty string`);
      return;
    }
    if (!["string", "number", "boolean"].includes(typeof rawValue)) {
      issues.push(`${field}[${index}].Value: must be a string, number, or boolean`);
      return;
    }
    result[rawKey] = String(rawValue);
  });
  return result;
}

function mergeWithoutOverwrite(target: Record<string, string>, source: Record<string, string>): void {
  for (const [key, value] of Object.entries(source)) {
    if (!(key in target)) target[key] = value;
  }
}

function prepareAzureRecord(record: unknown): Record<string, unknown> {
  if (!isRecord(record)) throw new FocusValidationError(["record must be a JSON object"]);
  const issues: string[] = [];
  const prepared = coerceNumericFields(record, issues);
  prepared.Tags = parseAzureTags(prepared.Tags, issues);
  prepared.ServiceProviderName =
    prepared.ServiceProviderName ?? prepared.ProviderName ?? prepared.HostProviderName ?? "Microsoft Azure";
  if (issues.length > 0) throw new FocusValidationError(issues);
  return prepared;
}

function prepareGcpRecord(record: unknown): Record<string, unknown> {
  if (!isRecord(record)) throw new FocusValidationError(["record must be a JSON object"]);
  const issues: string[] = [];
  const prepared = coerceNumericFields(record, issues);

  const tags: Record<string, string> = {};
  if (isRecord(prepared.Tags)) {
    for (const [key, value] of Object.entries(prepared.Tags)) {
      if (["string", "number", "boolean"].includes(typeof value)) tags[key] = String(value);
    }
  } else if (prepared.Tags !== undefined && prepared.Tags !== null) {
    issues.push("Tags: must be an object when supplied");
  }

  mergeWithoutOverwrite(tags, extractKeyValueRecords(prepared.x_Tags, "x_Tags", issues));
  mergeWithoutOverwrite(tags, extractKeyValueRecords(prepared.x_Labels, "x_Labels", issues));
  mergeWithoutOverwrite(tags, extractKeyValueRecords(prepared.x_ProjectLabels, "x_ProjectLabels", issues));

  prepared.Tags = tags;
  prepared.ServiceProviderName =
    prepared.ServiceProviderName ?? prepared.ProviderName ?? prepared.HostProviderName ?? "Google Cloud";
  if (issues.length > 0) throw new FocusValidationError(issues);
  return prepared;
}

function normalizeAdaptedBatch<T extends AdapterName>(
  records: unknown,
  version: string,
  adapter: T,
  prepare: (record: unknown) => Record<string, unknown>,
  maxRecords = 1_000
): FocusBatchResult & { adapter: T } {
  if (!Array.isArray(records)) throw new FocusValidationError(["records must be an array"]);
  const prepared = records.map((record, index) => {
    try {
      return prepare(record);
    } catch (error) {
      if (error instanceof FocusValidationError) {
        throw new FocusValidationError(error.issues.map((issue) => `records[${index}].${issue}`));
      }
      throw error;
    }
  });
  return { adapter, ...normalizeFocusBatch(prepared, version, maxRecords) };
}

export function normalizeAzureFocusRecord(record: unknown, version: string): FocusDecisionContext {
  return normalizeFocusRecord(prepareAzureRecord(record), version);
}

export function normalizeAzureFocusBatch(
  records: unknown,
  version: string,
  maxRecords = 1_000
): FocusBatchResult & { adapter: "azure-cost-management" } {
  return normalizeAdaptedBatch(records, version, "azure-cost-management", prepareAzureRecord, maxRecords);
}

export function normalizeGcpFocusRecord(record: unknown, version: string): FocusDecisionContext {
  return normalizeFocusRecord(prepareGcpRecord(record), version);
}

export function normalizeGcpFocusBatch(
  records: unknown,
  version: string,
  maxRecords = 1_000
): FocusBatchResult & { adapter: "gcp-bigquery" } {
  return normalizeAdaptedBatch(records, version, "gcp-bigquery", prepareGcpRecord, maxRecords);
}
