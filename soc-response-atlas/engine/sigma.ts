import type { Condition, Predicate, Scalar } from "../schemas/detection-spec.ts";
import { fieldsUsed } from "./validate.ts";
import { UnsupportedError, type Backend } from "./backends.ts";
import { SEVERITY, mins, ruleDescription, span, tacticSlug } from "./common.ts";

// Sigma backend: one Sigma rule per spec, plus a Sigma correlation rule (Sigma 2.0)
// for threshold logic. Sigma converts to 30+ SIEMs with sigma-cli / pySigma, so this
// is the route to anything Atlas has no native backend for.
// Every predicate becomes its own named selection and the spec's boolean tree becomes
// the condition string, so nesting and NOT survive exactly. Strings are emitted as
// JSON-quoted scalars, which are valid YAML, so no value can break the document.

const BASENAME = new Set(["Image", "ParentImage"]);
const HASH_PREFIX: Record<string, string> = { "process.hash.sha256": "SHA256=", "process.hash.sha1": "SHA1=", "process.hash.md5": "MD5=" };
const q = (v: Scalar) => (typeof v === "string" ? JSON.stringify(v) : String(v));

function selection(p: Predicate, field: string): { key: string; values: Scalar[] } {
  const vals = Array.isArray(p.value) ? p.value : p.value === undefined ? [] : [p.value];
  const hash = HASH_PREFIX[p.field];
  const base = BASENAME.has(field);
  const exact = (v: Scalar) => (hash ? `${hash}${v}` : base ? `\\${v}` : v);
  const mod = hash ? "|contains" : base ? "|endswith" : "";
  switch (p.op) {
    case "eq": case "ne": return { key: field + mod, values: [exact(vals[0])] };
    case "in": return { key: field + mod, values: vals.map(exact) };
    case "contains": case "startswith": case "endswith":
      if (hash) throw new UnsupportedError(`sigma: ${p.op} on a hash field has no meaning`);
      return { key: `${field}|${p.op}`, values: vals };
    case "regex": return { key: `${field}|re|i`, values: vals };
    case "exists": return { key: `${field}|exists`, values: [true] };
    case "gt": case "gte": case "lt": case "lte": return { key: `${field}|${p.op}`, values: vals };
  }
}

export const sigma: Backend = {
  id: "sigma",
  compile(spec, { mapping, pack, atlasBase, ruleGuid }) {
    const src = mapping.logsources[spec.source];
    if (!src) throw new UnsupportedError(`sigma has no mapping for source ${spec.source}`);
    const used = fieldsUsed(spec);
    const unmapped = used.filter((f) => !src.fields[f]);
    if (unmapped.length) throw new UnsupportedError(`sigma cannot map: ${unmapped.join(", ")} (see content/siem/sigma.yaml)`);

    const sels: string[] = [];
    const cond = (c: Condition): string => {
      if ("all" in c) return c.all.map((x) => wrap(x)).join(" and ");
      if ("any" in c) return c.any.map((x) => wrap(x)).join(" or ");
      if ("not" in c) return `not ${wrap(c.not)}`;
      const { key, values } = selection(c, src.fields[c.field]);
      const name = `sel${sels.length + 1}`;
      sels.push(`    ${name}:\n      ${q(key)}:${values.length === 1 ? ` ${q(values[0])}` : values.map((v) => `\n        - ${q(v)}`).join("")}`);
      return c.op === "ne" ? `not ${name}` : name;
    };
    const wrap = (c: Condition) => ("all" in c || "any" in c ? `(${cond(c)})` : cond(c));
    const condition = cond(spec.logic.where);

    const ls = src.table.split(",").map((kv) => kv.trim().split(/:\s*/)).map(([k, v]) => `    ${k}: ${v}`).join("\n");
    const tactics = [...new Set(spec.tactics ?? pack.tactics)];
    const tags = [...tactics.map((t) => `attack.${tacticSlug(t)}`), `attack.${spec.technique_id.toLowerCase()}`, ...spec.sub_techniques.map((s) => `attack.${s.toLowerCase()}`)];
    const name = spec.id.toLowerCase().replace(/[^a-z0-9]+/g, "_");
    const isThr = spec.logic.kind === "threshold";
    const doc = [
      `title: ${q(`${spec.id} - ${spec.title}`)}`,
      `id: ${ruleGuid}`,
      ...(isThr ? [`name: ${name}`] : []),
      `status: ${spec.status === "stable" ? "stable" : spec.status === "test" ? "test" : "experimental"}`,
      `description: ${q(ruleDescription(spec, pack, atlasBase, 2000))}`,
      `references:`, ...[`${atlasBase}/attack/${spec.technique_id}`, ...spec.references].map((r) => `    - ${q(r)}`),
      `author: "Basyrix Atlas (generated from spec ${spec.id})"`,
      `tags:`, ...tags.map((t) => `    - ${t}`),
      `logsource:`, ls,
      `detection:`, ...sels, `    condition: ${condition}`,
      ...(spec.false_positives.length ? [`falsepositives:`, ...spec.false_positives.map((f) => `    - ${q(f)}`)] : []),
      `level: ${SEVERITY[spec.severity].sigma}`,
    ];
    if (isThr) {
      const l = spec.logic as Extract<typeof spec.logic, { kind: "threshold" }>;
      const op = l.op;
      const distinct = l.measure.fn === "distinct_count";
      doc.push(
        `---`,
        `title: ${q(`${spec.id} - ${spec.title} (threshold)`)}`,
        `status: ${spec.status === "stable" ? "stable" : "experimental"}`,
        `correlation:`,
        `    type: ${distinct ? "value_count" : "event_count"}`,
        `    rules:`, `        - ${name}`,
        `    group-by:`, ...l.group_by.map((g) => `        - ${src.fields[g]}`),
        `    timespan: ${span(mins(l.window))}`,
        `    condition:`, `        ${op}: ${l.value}`, ...(distinct ? [`        field: ${src.fields[l.measure.field!]}`] : []),
        `level: ${SEVERITY[spec.severity].sigma}`,
      );
    }
    const warnings = ["Sigma rules are converted by sigma-cli or pySigma; check the converted query for your backend before deploying"];
    return { siem: "sigma", files: { [`${spec.id}.sigma.yml`]: doc.join("\n") + "\n" }, warnings };
  },
};
