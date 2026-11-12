import type { Condition, Scalar } from "../schemas/detection-spec.ts";
import { fieldsUsed } from "./validate.ts";
import { UnsupportedError, type Backend } from "./backends.ts";
import { INGEST_ALLOWANCE_MIN, SEVERITY, TACTIC_ID, mins, ruleDescription, span } from "./common.ts";

// Elastic Security backend: an ES|QL query and the Kibana detection rule that runs it
// (POST /api/detection_engine/rules, or Import rules with the .ndjson).
// String compares go through TO_LOWER() against a lower-cased literal (the IR is
// case-insensitive; ES|QL == is not). contains/startswith/endswith use LOCATE,
// STARTS_WITH and ENDS_WITH, so a value is never read as a LIKE wildcard.

const ATTACK = "https://attack.mitre.org";
const isPath = (v: string) => /^[A-Za-z_@][\w.@]*$/.test(v);
const alias = (f: string) => f.replaceAll(".", "_");
const str = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const lit = (v: Scalar) => (typeof v === "string" ? str(v.toLowerCase()) : String(v));

function renderCond(c: Condition, ref: (f: string) => string): string {
  if ("all" in c) return c.all.map((x) => `(${renderCond(x, ref)})`).join(" AND ");
  if ("any" in c) return c.any.map((x) => `(${renderCond(x, ref)})`).join(" OR ");
  if ("not" in c) return `NOT (${renderCond(c.not, ref)})`;
  const f = ref(c.field);
  const vals = Array.isArray(c.value) ? c.value : c.value === undefined ? [] : [c.value];
  const lf = typeof vals[0] === "string" ? `TO_LOWER(${f})` : f;
  const any = (fn: (v: string) => string) => vals.map((v) => fn(lit(v))).join(" OR ");
  switch (c.op) {
    case "exists": return `${f} IS NOT NULL`;
    case "eq": return `${lf} == ${lit(vals[0])}`;
    case "ne": return `${lf} != ${lit(vals[0])}`;
    case "in": return `${lf} IN (${vals.map(lit).join(", ")})`;
    case "contains": return any((v) => `LOCATE(${lf}, ${v}) > 0`);
    case "startswith": return any((v) => `STARTS_WITH(${lf}, ${v})`);
    case "endswith": return any((v) => `ENDS_WITH(${lf}, ${v})`);
    case "regex": throw new UnsupportedError("regex: ES|QL RLIKE is an anchored Lucene dialect with no case-insensitive flag; express the match with contains/startswith/endswith");
    case "gt": return `${f} > ${lit(vals[0])}`;
    case "gte": return `${f} >= ${lit(vals[0])}`;
    case "lt": return `${f} < ${lit(vals[0])}`;
    case "lte": return `${f} <= ${lit(vals[0])}`;
  }
}

export const elastic: Backend = {
  id: "elastic",
  compile(spec, { mapping, pack, atlasBase, ruleGuid }) {
    const src = mapping.logsources[spec.source];
    if (!src) throw new UnsupportedError(`elastic has no mapping for source ${spec.source}`);
    const used = fieldsUsed(spec);
    const unmapped = used.filter((f) => !src.fields[f]);
    if (unmapped.length) throw new UnsupportedError(`elastic cannot map: ${unmapped.join(", ")}`);

    // ECS fields are used as they are; anything that needs an expression is EVALed to an alias first.
    const ref = (f: string) => (isPath(src.fields[f]) ? src.fields[f] : alias(f));
    const evals = used.filter((f) => !isPath(src.fields[f])).map((f) => `${alias(f)} = ${src.fields[f]}`);

    const runMin = mins(spec.schedule.run_every);
    const l = spec.logic;
    const periodMin = l.kind === "threshold" ? Math.max(mins(l.window), runMin) : runMin + INGEST_ALLOWANCE_MIN;
    const L: string[] = [];
    // Non-aggregating ES|QL rules need _id/_index/_version so alerts de-duplicate across overlapping runs.
    L.push(`FROM ${src.table}${l.kind === "match" ? " METADATA _id, _index, _version" : ""}`);
    if (src.filter) L.push(`| WHERE ${src.filter}`);
    if (evals.length) L.push(`| EVAL ${evals.join(",\n       ")}`);
    L.push(`| WHERE ${renderCond(l.where, ref)}`);
    if (l.kind === "threshold") {
      const m = l.measure.fn === "count" ? "COUNT(*)" : `COUNT_DISTINCT(${ref(l.measure.field!)})`;
      const set = l.measure.fn === "distinct_count" ? `,\n        ${alias(l.measure.field!)}_Set = VALUES(${ref(l.measure.field!)})` : "";
      L.push(`| STATS Measure = ${m},\n        FirstSeen = MIN(@timestamp),\n        LastSeen = MAX(@timestamp)${set}\n  BY ${l.group_by.map(ref).join(", ")}`);
      L.push(`| WHERE Measure ${l.op === "gte" ? ">=" : ">"} ${l.value}`);
    } else {
      L.push(`| KEEP _id, _index, _version, @timestamp, ${[...new Set(used.map(ref))].join(", ")}`);
    }
    const query = L.join("\n");

    const tactics = [...new Set(spec.tactics ?? pack.tactics)];
    const threat = tactics.map((t) => {
      const id = TACTIC_ID[t];
      if (!id) throw new UnsupportedError(`unknown ATT&CK tactic "${t}"`);
      return {
        framework: "MITRE ATT&CK",
        tactic: { id, name: t, reference: `${ATTACK}/tactics/${id}/` },
        technique: [{
          id: spec.technique_id, name: pack.name, reference: `${ATTACK}/techniques/${spec.technique_id}/`,
          subtechnique: spec.sub_techniques.map((s) => ({ id: s, name: s, reference: `${ATTACK}/techniques/${s.replace(".", "/")}/` })),
        }],
      };
    });
    const rule = {
      rule_id: ruleGuid,
      name: `${spec.id} - ${spec.title}`,
      description: ruleDescription(spec, pack, atlasBase),
      type: "esql",
      language: "esql",
      query,
      severity: SEVERITY[spec.severity].elastic,
      risk_score: SEVERITY[spec.severity].risk,
      interval: span(runMin),
      from: `now-${span(periodMin)}`,
      enabled: false, // ships disabled; enable after validating against your own data
      threat,
      tags: ["Atlas", `Atlas: ${spec.id}`, `Technique: ${spec.technique_id}`, `Status: ${spec.status}`],
      false_positives: spec.false_positives,
      references: [`${atlasBase}/attack/${spec.technique_id}`, ...spec.references],
      author: ["Basyrix Atlas"],
      license: "Elastic License v2",
      max_signals: 100,
      version: 1,
    };
    const header = `// ${spec.id} - ${spec.title}\n// ATT&CK: ${spec.technique_id}  Severity: ${spec.severity}  Runs every ${span(runMin)}, looks back ${span(periodMin)}. Ships disabled.\n`;
    const warnings = [`index patterns are the Elastic integration defaults (${src.table}); trim them to what you ingest`];
    if (spec.status === "experimental") warnings.push("experimental: run the query in Discover over real data before enabling");
    return {
      siem: "elastic",
      files: { [`${spec.id}.esql`]: header + query + "\n", [`${spec.id}.elastic.json`]: JSON.stringify(rule, null, 2) + "\n", [`${spec.id}.ndjson`]: JSON.stringify(rule) + "\n" },
      warnings,
    };
  },
};
