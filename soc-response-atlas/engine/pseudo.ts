import type { Condition, DetectionSpec } from "../schemas/detection-spec.ts";

const OPW: Record<string, string> = {
  eq: "is", ne: "is not", in: "is one of", contains: "contains any of",
  startswith: "starts with any of", endswith: "ends with any of", regex: "matches",
  exists: "exists", gt: ">", gte: ">=", lt: "<", lte: "<=",
};
const lit = (v: unknown): string =>
  Array.isArray(v)
    ? v.length > 6 ? `(${v.slice(0, 6).map(lit).join(", ")}, ... +${v.length - 6} more)` : `(${v.map(lit).join(", ")})`
    : JSON.stringify(v);

function cond(c: Condition, depth = 0): string[] {
  const pad = "  ".repeat(depth);
  if ("all" in c) return c.all.flatMap((x, i) => withJoin(cond(x, depth + 1), i ? "AND " : "    ", pad));
  if ("any" in c) return [pad + "ANY OF:", ...c.any.flatMap((x) => cond(x, depth + 1))];
  if ("not" in c) return [pad + "NOT:", ...cond(c.not, depth + 1)];
  return [`${pad}${c.field} ${OPW[c.op]}${c.op === "exists" ? "" : " " + lit(c.value)}`];
}
const withJoin = (lines: string[], j: string, pad: string) =>
  lines.map((l, i) => (i === 0 ? pad + j + l.trimStart() : l));

export function renderPseudo(s: DetectionSpec, techniqueName: string): string {
  const L: string[] = [];
  L.push(`DETECTION ${s.id}: ${s.title}`);
  L.push(`  ATT&CK    ${s.technique_id} ${techniqueName}${s.sub_techniques.length ? " (" + s.sub_techniques.join(", ") + ")" : ""}`);
  L.push(`  SEVERITY  ${s.severity}   STATUS ${s.status}   RUNS every ${s.schedule.run_every}`);
  L.push(`  SOURCE    ${s.source}`);
  L.push(`  WHEN`);
  L.push(...cond(s.logic.where, 2));
  if (s.logic.kind === "threshold") {
    const l = s.logic;
    const m = l.measure.fn === "count" ? "count(events)" : `distinct(${l.measure.field})`;
    L.push(`  GROUP BY  ${l.group_by.join(", ")}`);
    L.push(`  FIRE IF   ${m} ${l.op === "gte" ? ">=" : ">"} ${l.value} within ${l.window}`);
  } else L.push(`  FIRE      once per matching event`);
  L.push(`  ENTITIES  ${s.entities.map((e) => `${e.type}=${e.field}`).join("  ")}`);
  if (s.false_positives.length) L.push(`  EXPECT FP ${s.false_positives.join("; ")}`);
  return L.join("\n") + "\n";
}
