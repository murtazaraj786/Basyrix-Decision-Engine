// Parses real Elastic Security detection rules (TOML) out of a local clone of
// the public elastic/detection-rules repo, builds a technique_id -> rules map,
// written to content/sentinel/elastic-rules-by-technique.json for
// scripts/enrich-packs-with-sentinel-kql.ts to fold into each pack's
// queries.esql (Elastic's query languages -- EQL, ES|QL, or Kuery/Lucene for
// the filter-only ones -- all get an honest language tag rather than being
// relabeled as ES|QL across the board).
//
// Usage: ELASTIC_RULES_PATH=/workspace/elastic-detection-rules npx tsx scripts/import-elastic-rules.ts

import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";

const REPO_PATH = process.env.ELASTIC_RULES_PATH ?? "/workspace/elastic-detection-rules";
const OUTPUT_PATH = "content/sentinel/elastic-rules-by-technique.json";
const SKIP_DIRS = new Set(["_deprecated"]);

interface ElasticRule {
  source: "elastic-detection-rules";
  ruleId: string;
  name: string;
  severity: string;
  language: string;
  description: string;
  query: string;
  specificTechnique: string;
}

interface ThreatTechnique {
  id?: string;
}
interface ThreatEntry {
  technique?: ThreatTechnique[];
}
interface RuleToml {
  rule?: {
    name?: string;
    description?: string;
    severity?: string;
    language?: string;
    query?: string;
    rule_id?: string;
    threat?: ThreatEntry[];
  };
}

async function walk(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...(await walk(full)));
    else if (entry.name.endsWith(".toml")) files.push(full);
  }
  return files;
}

function firstParagraph(text: string, maxLen = 400): string {
  const clean = text.replace(/\s+/g, " ").trim();
  if (clean.length <= maxLen) return clean;
  const cut = clean.slice(0, maxLen);
  const lastPeriod = cut.lastIndexOf(". ");
  return (lastPeriod > 80 ? cut.slice(0, lastPeriod + 1) : cut) + "..";
}

function parseRule(raw: string): ElasticRule[] {
  let doc: RuleToml;
  try {
    doc = parseToml(raw) as RuleToml;
  } catch {
    return [];
  }
  const rule = doc.rule;
  if (!rule?.query || !rule.name || !rule.threat?.length) return [];

  const techniqueIds = new Set<string>();
  for (const threat of rule.threat) {
    for (const t of threat.technique ?? []) {
      if (t.id && /^T\d{4}$/.test(t.id)) techniqueIds.add(t.id);
    }
  }
  if (techniqueIds.size === 0) return [];

  const description = firstParagraph(rule.description ?? rule.name);
  const language = rule.language ?? "kuery";

  return Array.from(techniqueIds).map((t) => ({
    source: "elastic-detection-rules" as const,
    ruleId: rule.rule_id ?? rule.name!,
    name: rule.name!,
    severity: rule.severity ?? "medium",
    language,
    description,
    query: rule.query!.trim(),
    specificTechnique: t,
  }));
}

async function main() {
  const rulesByTechnique = new Map<string, ElasticRule[]>();
  const files = await walk(join(REPO_PATH, "rules"));
  let mapped = 0;

  for (const file of files) {
    const raw = await readFile(file, "utf8");
    const rules = parseRule(raw);
    for (const r of rules) {
      const list = rulesByTechnique.get(r.specificTechnique) ?? [];
      list.push(r);
      rulesByTechnique.set(r.specificTechnique, list);
    }
    mapped += rules.length;
  }
  console.log(`elastic-detection-rules: ${files.length} toml files -> ${mapped} technique mappings`);

  // Prefer ES|QL (newest, most SQL-like/readable) > EQL > Kuery/Lucene, then by severity.
  const languageRank: Record<string, number> = { esql: 0, eql: 1, kuery: 2, lucene: 3 };
  const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const output: Record<string, ElasticRule[]> = {};
  for (const [technique, rules] of rulesByTechnique) {
    const deduped = Array.from(new Map(rules.map((r) => [r.ruleId, r])).values());
    deduped.sort(
      (a, b) =>
        (languageRank[a.language] ?? 4) - (languageRank[b.language] ?? 4) ||
        (severityRank[a.severity] ?? 2) - (severityRank[b.severity] ?? 2)
    );
    output[technique] = deduped.slice(0, 4);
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
