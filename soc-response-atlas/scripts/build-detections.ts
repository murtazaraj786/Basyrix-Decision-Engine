// Compile all detection specs (authored + generated from reviewed threat
// reports) for every SIEM backend. Fails closed: invalid spec, failing test
// or lint error exits non-zero. Non-TLP:CLEAR output goes to .private/.
import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { readdirSync } from "node:fs";
import type { DetectionSpec } from "../schemas/detection-spec.ts";
import { ROOT, loadCatalogue, loadMapping, loadPacks, loadReports, loadSpecs } from "../engine/load.ts";
import { validateSpec } from "../engine/validate.ts";
import { runTests } from "../engine/evaluate.ts";
import { renderPseudo } from "../engine/pseudo.ts";
import { iocSpecs } from "../engine/ioc.ts";
import { UnsupportedError } from "../engine/backends.ts";
import { BACKENDS, PRIMARY } from "../engine/registry.ts";
import { ruleGuid } from "../engine/guid.ts";

const ATLAS_BASE = process.env.ATLAS_BASE ?? "https://atlas.basyrix.com";
const PUBLIC = join(ROOT, "public/api/detections");
const PRIVATE = join(ROOT, ".private/detections");

const [catalogue, packs, authored, reports] = await Promise.all([loadCatalogue(), loadPacks(), loadSpecs(), loadReports()]);
const mappings = Object.fromEntries(await Promise.all(BACKENDS.map(async (b) => [b.id, await loadMapping(b.id)])));

await rm(PUBLIC, { recursive: true, force: true });
await rm(PRIVATE, { recursive: true, force: true });

interface Item { spec: DetectionSpec; tlp: string; sample: boolean }
const items: Item[] = authored.map((spec) => ({ spec, tlp: "CLEAR", sample: false }));
const reportNotes: Record<string, string[]> = {};
for (const r of reports) {
  const g = iocSpecs(r);
  reportNotes[r.id] = g.notes;
  g.specs.forEach((spec) => items.push({ spec, tlp: r.tlp, sample: r.sample }));
}

const errors: string[] = [];
const index: unknown[] = [];
const seen = new Set<string>();
const unsupportedNotes: string[] = [];

for (const { spec, tlp, sample } of items) {
  if (seen.has(spec.id)) { errors.push(`${spec.id}: duplicate id`); continue; }
  seen.add(spec.id);
  const problems = validateSpec(spec, catalogue, packs);
  if (problems.length) { errors.push(...problems.map((p) => `${spec.id}: ${p}`)); continue; }
  const results = runTests(spec);
  results.filter((r) => !r.pass).forEach((r) => errors.push(`${spec.id}: TEST FAIL "${r.name}" expected ${r.expect} got ${r.got}`));

  const pack = packs.get(spec.technique_id)!;
  const dir = join(tlp === "CLEAR" ? PUBLIC : PRIVATE);
  const compiled: Record<string, { status: string; files?: string[]; warnings?: string[]; reason?: string }> = {};
  await mkdir(join(dir, "pseudo"), { recursive: true });
  await writeFile(join(dir, "pseudo", `${spec.id}.txt`), renderPseudo(spec, pack.name));
  for (const b of BACKENDS) {
    try {
      const art = b.compile(spec, { mapping: mappings[b.id], pack, atlasBase: ATLAS_BASE, ruleGuid: await ruleGuid(`atlas-detection:${spec.id}`) });
      await mkdir(join(dir, b.id), { recursive: true });
      for (const [name, content] of Object.entries(art.files)) await writeFile(join(dir, b.id, name), content);
      compiled[b.id] = { status: "ok", files: Object.keys(art.files), warnings: art.warnings };
    } catch (e) {
      if (!(e instanceof UnsupportedError)) throw e;
      compiled[b.id] = { status: "unsupported", reason: e.message };
      if (spec.provenance.kind === "authored" && b.id === PRIMARY) errors.push(`${spec.id}: ${b.id}: ${e.message}`);
      else unsupportedNotes.push(`${spec.id} on ${b.id}: ${e.message}`);
    }
  }
  if (tlp === "CLEAR") index.push({
    id: spec.id, title: spec.title, technique_id: spec.technique_id, severity: spec.severity, status: spec.status,
    source: spec.source, kind: spec.provenance.kind, report_id: spec.provenance.report_id, sample,
    tests: { total: results.length, passed: results.filter((r) => r.pass).length }, compiled,
  });
}

// Report coverage: which reported TTPs have an authored detection, which are gaps.
const coverage = reports.map((r) => {
  const ttps = r.ttps.map((t) => {
    const covering = authored.filter((s) => s.technique_id === t.technique_id).map((s) => s.id);
    return { technique_id: t.technique_id, behaviour: t.behaviour, covered_by: covering, gap: covering.length === 0, atlas_pack: packs.has(t.technique_id) };
  });
  return {
    id: r.id, title: r.title, published: r.published, tlp: r.tlp, reviewed: r.reviewed, sample: r.sample,
    ioc_counts: Object.fromEntries([...new Set(r.iocs.map((i) => i.type))].map((t) => [t, r.iocs.filter((i) => i.type === t).length])),
    generated: items.filter((i) => i.spec.provenance.report_id === r.id).map((i) => i.spec.id),
    ttps, notes: reportNotes[r.id],
  };
});
await mkdir(join(PUBLIC, "intel"), { recursive: true });
for (const c of coverage) {
  const dir = c.tlp === "CLEAR" ? join(PUBLIC, "intel") : join(PRIVATE, "intel");
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, `${c.id}.json`), JSON.stringify(c, null, 2) + "\n");
}
await writeFile(join(PUBLIC, "index.json"), JSON.stringify({ count: index.length, detections: index }, null, 2) + "\n");

const priv = items.filter((i) => i.tlp !== "CLEAR").length;
console.log(`detections: ${items.length} specs (${authored.length} authored, ${items.length - authored.length} IOC-generated), ${priv} private (TLP != CLEAR)`);
for (const c of coverage) console.log(`  ${c.id}: ${c.generated.length} generated, gaps: ${c.ttps.filter((t) => t.gap).map((t) => t.technique_id).join(", ") || "none"}${c.notes.length ? ` | ${c.notes.length} note(s)` : ""}`);
if (unsupportedNotes.length) console.log(`  not expressible (reported, no rule emitted):\n    ${unsupportedNotes.join("\n    ")}`);
if (errors.length) { console.error(`\n${errors.length} error(s):\n- ` + errors.join("\n- ")); process.exit(1); }
console.log("ok");
