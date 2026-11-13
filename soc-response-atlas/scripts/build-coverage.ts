// Builds public/api/coverage.json: for every Atlas technique, the distinct detection queries
// per SIEM (pack KQL/SPL/ES|QL content plus Atlas's own compiled detections) and the data
// sources each one needs. The Coverage page intersects this with a pasted inventory, in the
// browser; nothing about anyone's estate is ever sent anywhere.
//   node --experimental-strip-types scripts/build-coverage.ts      (after build-static-api)
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ROOT, loadMapping, loadSpecs } from "../engine/load.ts";
import { elasticSources, kqlSources, splSources, type Requirement } from "../engine/sources.ts";
import type { RecommendationPack } from "../schemas/recommendation-pack.ts";

const API = join(ROOT, "public/api");
const SIEMS = {
  sentinel: { label: "Microsoft Sentinel", slot: "kql", extract: kqlSources },
  splunk: { label: "Splunk", slot: "spl", extract: splSources },
  elastic: { label: "Elastic Security", slot: "esql", extract: elasticSources },
} as const;
type Siem = keyof typeof SIEMS;

interface Query extends Requirement { id: string; siem: Siem; name: string; origin: "pack" | "atlas"; techniques: string[] }
const queries = new Map<string, Query>();
const techniques: { id: string; name: string; tactics: string[]; priority: string; status: string; q: Record<Siem, string[]> }[] = [];

const norm = (s: string) => s.replace(/\s+/g, " ").trim();
/** Display name: drop the upstream rule GUID prefix and use the house punctuation. */
const display = (n: string) => n.replace(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\s*[\u2014\u2013-]\s*/i, "").replace(/\s*[\u2014\u2013]\s*/g, ": ").trim();
function add(siem: Siem, text: string, name: string, origin: Query["origin"], tech: string, req: Requirement): string {
  const key = `${siem}\u0000${norm(text)}`;
  let q = queries.get(key);
  if (!q) { q = { id: `${siem[0]}${queries.size + 1}`, siem, name: display(name), origin, techniques: [], ...req }; queries.set(key, q); }
  if (!q.techniques.includes(tech)) q.techniques.push(tech);
  return q.id;
}

const ids = (await readdir(join(API, "recommendations"))).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5)).sort();
for (const id of ids) {
  const p: RecommendationPack = JSON.parse(await readFile(join(API, "recommendations", `${id}.json`), "utf8"));
  const q = { sentinel: [], splunk: [], elastic: [] } as Record<Siem, string[]>;
  for (const [siem, cfg] of Object.entries(SIEMS) as [Siem, (typeof SIEMS)[Siem]][])
    for (const x of p.queries[cfg.slot]) q[siem].push(add(siem, x.query, x.name, "pack", id, cfg.extract(x.query)));
  techniques.push({ id, name: p.name, tactics: p.tactics, priority: p.priority, status: p.status, q });
}

// Atlas's own authored detections: their sources come straight from the SIEM mappings.
const maps = { sentinel: await loadMapping("sentinel"), splunk: await loadMapping("splunk"), elastic: await loadMapping("elastic") };
for (const spec of await loadSpecs()) {
  const t = techniques.find((x) => x.id === spec.technique_id);
  if (!t) continue;
  for (const siem of Object.keys(SIEMS) as Siem[]) {
    const src = maps[siem].logsources[spec.source];
    if (!src) continue;
    const req: Requirement = siem === "sentinel" ? { groups: [{ any: [src.table], kind: "table" }], resolved: true, inferred: false, notes: [] }
      : siem === "splunk" ? { groups: [{ any: [src.requires ?? src.table], kind: "datamodel" }], resolved: true, inferred: false, notes: ["CIM data model"] }
      : { groups: [{ any: src.table.split(",").map((s) => s.trim()), kind: "pattern" }], resolved: true, inferred: false, notes: [] };
    t.q[siem].push(add(siem, `atlas:${spec.id}`, `${spec.id} ${spec.title}`, "atlas", t.id, req));
  }
}

const tactics = (JSON.parse(await readFile(join(API, "matrix-enterprise.json"), "utf8")) as { tactics: { id: string; name: string; techniques: { technique_id: string }[] }[] }).tactics
  .map((t) => ({ id: t.id, name: t.name, techniques: t.techniques.map((x) => x.technique_id) }));
const out = {
  schema: 1,
  note: "Data sources each Atlas detection query needs, per SIEM. Intersect with your own table/index inventory; see /coverage.",
  siems: Object.fromEntries(Object.entries(SIEMS).map(([k, v]) => [k, { label: v.label }])),
  tactics,
  techniques,
  queries: [...queries.values()].map(({ id, siem, name, origin, groups, resolved, inferred, notes, techniques: t }) => ({ id, siem, name, origin, groups, resolved, inferred, notes, techniques: t })),
};
await writeFile(join(API, "coverage.json"), JSON.stringify(out) + "\n");
const by = (s: Siem) => [...queries.values()].filter((q) => q.siem === s);
console.log(`coverage: ${Object.keys(SIEMS).map((s) => `${s} ${by(s as Siem).length} distinct queries (${by(s as Siem).filter((q) => !q.resolved).length} unresolved)`).join(", ")}`);
