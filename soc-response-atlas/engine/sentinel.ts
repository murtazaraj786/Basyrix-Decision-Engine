import { createHash } from "node:crypto";
import type { Condition, DetectionSpec, Scalar } from "../schemas/detection-spec.ts";
import { fieldsUsed } from "./validate.ts";
import { UnsupportedError, type Backend } from "./backends.ts";

const MAX_QUERY = 15000;          // Sentinel rejects longer queries
const MAX_PERIOD_MIN = 14 * 1440; // queryPeriod ceiling
const MIN_FREQ_MIN = 5;
const INGEST_ALLOWANCE_MIN = 15;  // ingestion lag cushion for match rules

const mins = (d: string) => Number(d.slice(0, -1)) * { m: 1, h: 60, d: 1440 }[d.slice(-1) as "m" | "h" | "d"];
const kqlSpan = (m: number) => (m % 1440 === 0 ? `${m / 1440}d` : m % 60 === 0 ? `${m / 60}h` : `${m}m`);
const iso = (m: number) =>
  m % 1440 === 0 ? `P${m / 1440}D` : m % 60 === 0 ? `PT${m / 60}H` : `PT${m}M`;

const SENTINEL_TACTIC: Record<string, string> = {
  Stealth: "DefenseEvasion",           // ATT&CK split; Sentinel enum still has DefenseEvasion. Verify on deploy.
  "Defense Impairment": "DefenseEvasion",
};
const tactic = (t: string) => SENTINEL_TACTIC[t] ?? t.replace(/[\s-]/g, "");

const ENTITY_COL = { account: "AccountCustomEntity", ip: "IPCustomEntity", host: "HostCustomEntity" } as const;
const ENTITY_ARM = {
  account: { entityType: "Account", identifier: "FullName" },
  ip: { entityType: "IP", identifier: "Address" },
  host: { entityType: "Host", identifier: "FullName" },
} as const;

const alias = (f: string) => f.replaceAll(".", "_");
const str = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const lit = (v: Scalar) => (typeof v === "string" ? str(v) : String(v));

function renderCond(c: Condition): string {
  if ("all" in c) return c.all.map((x) => `(${renderCond(x)})`).join(" and ");
  if ("any" in c) return c.any.map((x) => `(${renderCond(x)})`).join(" or ");
  if ("not" in c) return `not(${renderCond(c.not)})`;
  const f = alias(c.field);
  const vals = Array.isArray(c.value) ? c.value : c.value === undefined ? [] : [c.value];
  const isStr = typeof vals[0] === "string";
  switch (c.op) {
    case "exists": return `isnotempty(${f})`;
    case "eq": return isStr ? `${f} =~ ${lit(vals[0])}` : `${f} == ${lit(vals[0])}`;
    case "ne": return isStr ? `${f} !~ ${lit(vals[0])}` : `${f} != ${lit(vals[0])}`;
    case "in": return isStr ? `${f} in~ (${vals.map(lit).join(", ")})` : `${f} in (${vals.map(lit).join(", ")})`;
    case "contains": case "startswith": case "endswith":
      return vals.map((v) => `${f} ${c.op} ${lit(v)}`).join(" or ");
    case "regex": return `${f} matches regex ${str("(?i)" + vals[0])}`;
    case "gt": return `${f} > ${lit(vals[0])}`;
    case "gte": return `${f} >= ${lit(vals[0])}`;
    case "lt": return `${f} < ${lit(vals[0])}`;
    case "lte": return `${f} <= ${lit(vals[0])}`;
  }
}

// Deterministic rule id: stable per spec id so redeploys update, not duplicate.
// Identifier derivation only, no security function. Custom UUID (version 8).
function ruleGuid(name: string): string {
  const h = createHash("sha256").update(name).digest();
  h[6] = (h[6] & 0x0f) | 0x80; h[8] = (h[8] & 0x3f) | 0x80;
  const x = h.subarray(0, 16).toString("hex");
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

export const sentinel: Backend = {
  id: "sentinel",
  compile(spec, { mapping, pack, atlasBase }) {
    const warnings: string[] = [];
    const src = mapping.logsources[spec.source];
    if (!src) throw new UnsupportedError(`sentinel has no mapping for source ${spec.source}`);
    const used = fieldsUsed(spec);
    const unmapped = used.filter((f) => !src.fields[f]);
    if (unmapped.length) throw new UnsupportedError(`sentinel cannot map: ${unmapped.join(", ")}`);

    const types = spec.entities.map((e) => e.type);
    if (new Set(types).size !== types.length)
      throw new UnsupportedError("two entities of the same type would collide on one Sentinel entity column");

    const runMin = mins(spec.schedule.run_every);
    const isThr = spec.logic.kind === "threshold";
    const periodMin = spec.logic.kind === "threshold" ? Math.max(mins(spec.logic.window), runMin) : runMin + INGEST_ALLOWANCE_MIN;
    if (runMin < MIN_FREQ_MIN) throw new UnsupportedError(`run_every ${spec.schedule.run_every} below Sentinel minimum 5m`);
    if (periodMin > MAX_PERIOD_MIN) throw new UnsupportedError(`queryPeriod ${kqlSpan(periodMin)} exceeds Sentinel max 14d`);

    const extend = used.map((f) => `${alias(f)} = ${src.fields[f]}`);
    const L: string[] = [];
    L.push(`let lookback = ${kqlSpan(periodMin)};`);
    if (!isThr) L.push(`let runEvery = ${kqlSpan(runMin)};`);
    L.push(src.table);
    L.push(`| where TimeGenerated >= ago(lookback)`);
    if (!isThr) L.push(`| where ingestion_time() >= ago(runEvery)`);
    L.push(`| extend ${extend.join(",\n         ")}`);
    L.push(`| where ${renderCond(spec.logic.where)}`);

    let timeCol = "TimeGenerated";
    let keep: string[];
    if (spec.logic.kind === "threshold") {
      const l = spec.logic;
      const m = l.measure.fn === "count" ? "count()" : `dcount(${alias(l.measure.field!)})`;
      const set = l.measure.fn === "distinct_count" ? `,\n    ${alias(l.measure.field!)}_Set = make_set(${alias(l.measure.field!)}, 25)` : "";
      L.push(`| summarize Measure = ${m},\n    FirstSeen = min(TimeGenerated),\n    LastSeen = max(TimeGenerated)${set}\n    by ${l.group_by.map(alias).join(", ")}`);
      L.push(`| where Measure ${l.op === "gte" ? ">=" : ">"} ${l.value}`);
      timeCol = "FirstSeen";
      keep = [...l.group_by.map(alias), "Measure", "FirstSeen", "LastSeen"];
      if (set) keep.push(`${alias(l.measure.field!)}_Set`);
    } else keep = ["TimeGenerated", ...used.map(alias)];

    const entCols = spec.entities.map((e) => `${ENTITY_COL[e.type]} = ${alias(e.field)}`);
    L.push(`| extend timestamp = ${timeCol},\n         ${entCols.join(",\n         ")}`);
    L.push(`| project ${[...keep, "timestamp", ...spec.entities.map((e) => ENTITY_COL[e.type])].join(", ")}`);
    const deployable = L.join("\n");

    if (deployable.length > MAX_QUERY)
      throw new UnsupportedError(`query is ${deployable.length} chars, over Sentinel's ${MAX_QUERY} limit (use a watchlist for large IOC sets)`);

    const tactics = [...new Set((spec.tactics ?? pack.tactics).map(tactic))];
    const sev = spec.severity[0].toUpperCase() + spec.severity.slice(1);
    const header = [
      `// ${spec.id} - ${spec.title}`,
      `// Severity: ${sev}`,
      `// Tactics: ${tactics.join(",")}`,
      `// Techniques: ${spec.technique_id}`,
      `// QueryFrequency: ${iso(runMin)}  QueryPeriod: ${iso(periodMin)}`,
      `// Entities:`,
      ...spec.entities.map((e) => `//   ${ENTITY_ARM[e.type].entityType.padEnd(7)} -> ${ENTITY_COL[e.type]}`),
      `//`,
      `// ${spec.description.trim().replace(/\n/g, "\n// ")}`,
      `// Generated by Atlas detection engine from spec ${spec.id}. Do not edit; edit the spec.`,
      `// Status: ${spec.status}. Validate in a non-production workspace you own before enabling.`,
      ``,
    ].join("\n");

    const guid = ruleGuid(`atlas-detection:${spec.id}`);
    const atlasUrl = `${atlasBase}/attack/${spec.technique_id}`;
    const desc = [
      spec.description.trim(),
      `ATT&CK: ${spec.technique_id} ${pack.name}. Atlas guidance: ${atlasUrl}`,
      spec.false_positives.length ? `Expected false positives: ${spec.false_positives.join("; ")}` : "",
      pack.false_positive_considerations.length ? `Atlas FP notes: ${pack.false_positive_considerations.slice(0, 3).join("; ")}` : "",
    ].filter(Boolean).join("\n\n").slice(0, 4900);

    const arm = {
      $schema: "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
      contentVersion: "1.0.0.0",
      parameters: { workspace: { type: "String" } },
      resources: [{
        id: `[concat(resourceId('Microsoft.OperationalInsights/workspaces/providers', parameters('workspace'), 'Microsoft.SecurityInsights'),'/alertRules/${guid}')]`,
        name: `[concat(parameters('workspace'),'/Microsoft.SecurityInsights/${guid}')]`,
        type: "Microsoft.OperationalInsights/workspaces/providers/alertRules",
        kind: "Scheduled",
        apiVersion: "2023-12-01-preview",
        properties: {
          displayName: `${spec.id} - ${spec.title}`,
          description: desc,
          severity: sev,
          enabled: false, // generated rules ship disabled; enable only after validating in a workspace you own
          query: deployable,
          queryFrequency: iso(runMin),
          queryPeriod: iso(periodMin),
          triggerOperator: "GreaterThan",
          triggerThreshold: 0,
          suppressionDuration: "PT1H",
          suppressionEnabled: false,
          startTimeUtc: null,
          tactics,
          techniques: [spec.technique_id],
          subTechniques: spec.sub_techniques,
          alertRuleTemplateName: null,
          incidentConfiguration: {
            createIncident: true,
            groupingConfiguration: {
              enabled: false, reopenClosedIncident: false, lookbackDuration: "PT5H",
              matchingMethod: "AllEntities", groupByEntities: [], groupByAlertDetails: [], groupByCustomDetails: [],
            },
          },
          eventGroupingSettings: { aggregationKind: "SingleAlert" },
          alertDetailsOverride: null,
          customDetails: null,
          entityMappings: spec.entities.map((e) => ({
            fieldMappings: [{ identifier: ENTITY_ARM[e.type].identifier, columnName: ENTITY_COL[e.type] }],
            entityType: ENTITY_ARM[e.type].entityType,
          })),
          sentinelEntitiesMappings: null,
        },
      }],
    };

    if (spec.status === "experimental") warnings.push("experimental: confirm source table is non-empty in the target workspace and run the spec's tests against real telemetry");
    return {
      siem: "sentinel",
      files: {
        [`${spec.id}.kql`]: header + deployable + "\n",
        [`${spec.id}.json`]: JSON.stringify(arm, null, 4) + "\n",
      },
      warnings,
    };
  },
};
