// Parses real Sentinel analytic rules out of a local clone of the private
// murtazaraj786/ms-sentinel-as-code repo and builds a technique_id -> rules
// map, written to content/sentinel/rules-by-technique.json for
// scripts/enrich-packs-with-sentinel-kql.ts to consume.
//
// Two real sources, both already technique-tagged by their authors:
//  - Analytic Rules/BaseLine-Detections/**/Generic/*.kql -- Bell Integration's
//    own generic (non-sector-scoped) baseline detections, one technique-to-N
//    mapping per file via a leading `// Techniques: T####` comment header.
//  - GH Rule Export/{Azure-Sentinel-Official,reprise99-Sentinel-Queries}/**/*.yaml
//    -- community/Microsoft-official Sentinel rules using the standard
//    `relevantTechniques` YAML field.
//
// Usage: SENTINEL_REPO_PATH=/workspace/ms-sentinel-as-code npx tsx scripts/import-sentinel-kql.ts

import { mkdir, readdir, readFile, stat, writeFile } from "node:fs/promises";
import { join, sep } from "node:path";
import YAML from "yaml";

const REPO_PATH = process.env.SENTINEL_REPO_PATH ?? "/workspace/ms-sentinel-as-code";
const OUTPUT_PATH = "content/sentinel/rules-by-technique.json";

type Source = "bell-baseline" | "ms-sentinel-official" | "reprise99";

interface Rule {
  source: Source;
  ruleId: string;
  name: string;
  severity: string;
  description: string;
  query: string;
  specificTechnique: string;
}

function techniqueTokens(text: string): string[] {
  return Array.from(text.matchAll(/T\d{4}(?:\.\d{3})?/g)).map((m) => m[0]);
}

function parentId(techniqueId: string): string {
  return techniqueId.split(".")[0];
}

async function walk(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...(await walk(full)));
    else files.push(full);
  }
  return files;
}

function parseGenKql(content: string): Rule[] {
  const lines = content.split("\n");
  const headerLines: string[] = [];
  let bodyStart = 0;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim().startsWith("//") || lines[i].trim() === "") {
      headerLines.push(lines[i]);
      bodyStart = i + 1;
    } else break;
  }
  const header = headerLines.join("\n");

  const titleMatch = header.match(/^\/\/\s*(GEN-[A-Z]+-\d+)\s*\[([^\]]+)\]\s*-\s*(.+)$/m);
  const severityMatch = header.match(/^\/\/\s*Severity:\s*(.+)$/m);
  const techniquesMatch = header.match(/^\/\/\s*Techniques:\s*(.+)$/m);
  if (!titleMatch || !techniquesMatch) return [];

  const ruleId = titleMatch[1];
  const name = titleMatch[3].trim();
  const severity = severityMatch?.[1].trim() ?? "Medium";
  const techniques = techniqueTokens(techniquesMatch[1]);
  if (techniques.length === 0) return [];

  // Description: the prose comment line(s) after the metadata fields, before the blank/code line.
  const descLines = headerLines
    .filter((l) => l.trim().startsWith("//"))
    .map((l) => l.replace(/^\/\/\s?/, ""))
    .filter((l) => !/^(GEN-|Severity:|Tactics:|Techniques:|QueryFrequency:)/.test(l) && l.trim() !== "");
  const description = descLines.join(" ").trim() || name;

  const query = lines.slice(bodyStart).join("\n").trim();
  if (!query) return [];

  return techniques.map((t) => ({
    source: "bell-baseline" as const,
    ruleId,
    name,
    severity,
    description,
    query,
    specificTechnique: t,
  }));
}

interface SentinelYamlRule {
  id?: string;
  name?: string;
  description?: string;
  severity?: string;
  relevantTechniques?: string[];
  query?: string;
}

function parseYamlRule(raw: string, source: Source): Rule[] {
  let doc: SentinelYamlRule;
  try {
    doc = YAML.parse(raw);
  } catch {
    return [];
  }
  if (!doc?.query || !doc.relevantTechniques?.length || !doc.name) return [];
  const description = (doc.description ?? doc.name).replace(/^'|'$/g, "").replace(/\s+/g, " ").trim();
  return doc.relevantTechniques
    .filter((t) => /^T\d{4}/.test(t))
    .map((t) => ({
      source,
      ruleId: doc.id ?? doc.name!,
      name: doc.name!,
      severity: doc.severity ?? "Medium",
      description,
      query: doc.query!.trim(),
      specificTechnique: t,
    }));
}

async function main() {
  const rulesByTechnique = new Map<string, Rule[]>();
  const add = (r: Rule) => {
    const parent = parentId(r.specificTechnique);
    const list = rulesByTechnique.get(parent) ?? [];
    list.push(r);
    rulesByTechnique.set(parent, list);
  };

  // 1. Bell's own generic baseline detections.
  const baselineDir = join(REPO_PATH, "Analytic Rules/BaseLine-Detections");
  let bellCount = 0;
  try {
    const files = (await walk(baselineDir)).filter((f) => f.endsWith(".kql") && f.includes(`${sep}Generic${sep}`));
    for (const file of files) {
      const content = await readFile(file, "utf8");
      const rules = parseGenKql(content);
      rules.forEach(add);
      bellCount += rules.length;
    }
    console.log(`Bell baseline: ${files.length} generic .kql files -> ${bellCount} technique mappings`);
  } catch (err) {
    console.warn(`Skipping Bell baseline detections (${(err as Error).message})`);
  }

  // 2. Community/official YAML rule sources.
  const yamlSources: { dir: string; source: Source }[] = [
    { dir: join(REPO_PATH, "GH Rule Export/Azure-Sentinel-Official"), source: "ms-sentinel-official" },
    { dir: join(REPO_PATH, "GH Rule Export/reprise99-Sentinel-Queries"), source: "reprise99" },
  ];
  for (const { dir, source } of yamlSources) {
    try {
      await stat(dir);
    } catch {
      console.warn(`Skipping missing directory ${dir}`);
      continue;
    }
    const files = (await walk(dir)).filter((f) => f.endsWith(".yaml") || f.endsWith(".yml"));
    let mapped = 0;
    for (const file of files) {
      const raw = await readFile(file, "utf8");
      const rules = parseYamlRule(raw, source);
      rules.forEach(add);
      mapped += rules.length;
    }
    console.log(`${source}: ${files.length} yaml files -> ${mapped} technique mappings`);
  }

  // Sort each technique's rules: Bell's own first, then by severity (High > Medium > Low), cap at 6.
  const severityRank: Record<string, number> = { High: 0, Medium: 1, Low: 2, Informational: 3 };
  const sourceRank: Record<Source, number> = { "bell-baseline": 0, "ms-sentinel-official": 1, reprise99: 2 };
  const output: Record<string, Rule[]> = {};
  for (const [technique, rules] of rulesByTechnique) {
    const deduped = Array.from(new Map(rules.map((r) => [`${r.ruleId}:${r.query.slice(0, 80)}`, r])).values());
    deduped.sort(
      (a, b) =>
        sourceRank[a.source] - sourceRank[b.source] ||
        (severityRank[a.severity] ?? 1) - (severityRank[b.severity] ?? 1)
    );
    output[technique] = deduped.slice(0, 6);
  }

  await mkdir("content/sentinel", { recursive: true });
  await writeFile(OUTPUT_PATH, JSON.stringify(output, null, 2));

  const techniqueCount = Object.keys(output).length;
  const totalRules = Object.values(output).reduce((sum, r) => sum + r.length, 0);
  console.log(`\nWrote ${OUTPUT_PATH}: ${techniqueCount} techniques covered, ${totalRules} total rule entries.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
