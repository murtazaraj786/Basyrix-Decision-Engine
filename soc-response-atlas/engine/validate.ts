import type { Condition, DetectionSpec, Predicate } from "../schemas/detection-spec.ts";
import type { Catalogue } from "./load.ts";
import type { RecommendationPack } from "../schemas/recommendation-pack.ts";

export const STRING_OPS = new Set(["contains", "startswith", "endswith", "regex"]);
export const NUM_OPS = new Set(["gt", "gte", "lt", "lte"]);

export function predicates(c: Condition): Predicate[] {
  if ("all" in c) return c.all.flatMap(predicates);
  if ("any" in c) return c.any.flatMap(predicates);
  if ("not" in c) return predicates(c.not);
  return [c];
}

export function fieldsUsed(spec: DetectionSpec): string[] {
  const f = new Set<string>(predicates(spec.logic.where).map((p) => p.field));
  spec.entities.forEach((e) => f.add(e.field));
  if (spec.logic.kind === "threshold") {
    spec.logic.group_by.forEach((g) => f.add(g));
    if (spec.logic.measure.field) f.add(spec.logic.measure.field);
  }
  return [...f];
}

/** Returns a list of human-readable problems; empty means valid. */
export function validateSpec(
  spec: DetectionSpec,
  catalogue: Catalogue,
  packs: Map<string, RecommendationPack>,
): string[] {
  const errs: string[] = [];
  const ls = catalogue[spec.source];
  if (!ls) return [`unknown source "${spec.source}"`];
  const pack = packs.get(spec.technique_id);
  if (!pack) errs.push(`technique ${spec.technique_id} has no Atlas pack`);
  else if (spec.tactics) {
    const bad = spec.tactics.filter((t) => !pack.tactics.includes(t));
    if (bad.length) errs.push(`tactics not in Atlas pack for ${spec.technique_id}: ${bad.join(", ")}`);
  }
  for (const p of predicates(spec.logic.where)) {
    const t = ls.fields[p.field];
    if (!t) { errs.push(`field "${p.field}" not in source ${spec.source}`); continue; }
    if (p.op === "exists") continue;
    if (p.value === undefined) { errs.push(`${p.field} ${p.op} needs a value`); continue; }
    const vals = Array.isArray(p.value) ? p.value : [p.value];
    if (Array.isArray(p.value) && !["in", "contains", "startswith", "endswith"].includes(p.op))
      errs.push(`${p.field}: op ${p.op} takes a single value`);
    if (p.op === "in" && !Array.isArray(p.value)) errs.push(`${p.field}: "in" needs a list`);
    if (STRING_OPS.has(p.op) && t !== "string") errs.push(`${p.field}: op ${p.op} needs a string field`);
    if (NUM_OPS.has(p.op) && t !== "number") errs.push(`${p.field}: op ${p.op} needs a number field`);
    for (const v of vals) if (typeof v !== t)
      errs.push(`${p.field} is ${t} but value ${JSON.stringify(v)} is ${typeof v} (type mismatch can never match)`);
  }
  for (const e of spec.entities) if (!ls.fields[e.field]) errs.push(`entity field "${e.field}" not in source`);
  if (spec.logic.kind === "threshold") {
    const l = spec.logic;
    l.group_by.forEach((g) => { if (!ls.fields[g]) errs.push(`group_by "${g}" not in source`); });
    if (l.measure.fn === "distinct_count" && !l.measure.field) errs.push("distinct_count needs measure.field");
    if (l.measure.field && !ls.fields[l.measure.field]) errs.push(`measure field "${l.measure.field}" not in source`);
    for (const e of spec.entities) if (!l.group_by.includes(e.field))
      errs.push(`entity "${e.field}" must be in group_by (it is not in the aggregated output)`);
  }
  if (!spec.tests.some((t) => t.expect === "fire")) errs.push("needs at least one FIRE test");
  if (!spec.tests.some((t) => t.expect === "suppress")) errs.push("needs at least one SUPPRESS test");
  return errs;
}
