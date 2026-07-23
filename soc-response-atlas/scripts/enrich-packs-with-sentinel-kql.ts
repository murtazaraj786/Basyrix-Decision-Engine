// Folds real, technique-mapped Sentinel/Elastic detection rules into every
// recommendation pack's queries.kql / queries.esql and adds one concrete
// "real detection reference" investigation step. Uses YAML.parseDocument +
// targeted node mutation (not a full parse->object->stringify round trip) so
// the hand-authored flagship packs keep their original formatting except for
// the fields actually being enriched.
//
// Inputs (produced by scripts/import-sentinel-kql.ts and
// scripts/import-elastic-rules.ts):
//   content/sentinel/rules-by-technique.json          -- Sentinel/Bell KQL
//   content/sentinel/elastic-rules-by-technique.json  -- Elastic EQL/ES|QL/Kuery
//
// Usage: npx tsx scripts/enrich-packs-with-sentinel-kql.ts

import { readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import YAML from "yaml";

const CONTENT_DIR = "content/recommendations";

// MITRE renamed T1562 "Impair Defenses" to T1685 "Disable or Modify Tools" (see
// content/recommendations/T1685.yaml) after the rule libraries below were written,
// so neither source has caught up to the new ID yet -- fall back to the old one.
const TECHNIQUE_ALIASES: Record<string, string> = { T1685: "T1562" };

interface RuleEntry {
  source: string;
  ruleId: string;
  name: string;
  severity: string;
  description: string;
  query: string;
  specificTechnique: string;
  language?: string;
}

function sourceLabel(source: string): string {
  switch (source) {
    case "bell-baseline":
      return "Bell Integration baseline detection library";
    case "ms-sentinel-official":
      return "Microsoft's official Azure-Sentinel Detections (MIT licensed)";
    case "reprise99":
      return "reprise99/Sentinel-Queries (MIT licensed)";
    case "elastic-detection-rules":
      return "Elastic's official detection-rules repository (Elastic License v2)";
    default:
      return source;
  }
}

function ruleFor(technique: string, map: Record<string, RuleEntry[]>): RuleEntry[] {
  return map[technique] ?? (TECHNIQUE_ALIASES[technique] ? map[TECHNIQUE_ALIASES[technique]] : undefined) ?? [];
}

const SEVERITY_TO_PRIORITY: Record<string, string> = {
  critical: "high",
  high: "high",
  medium: "medium",
  low: "low",
  informational: "low",
};
const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };

function bestSeverity(rules: RuleEntry[]): string | undefined {
  if (rules.length === 0) return undefined;
  return rules
    .map((r) => r.severity.toLowerCase())
    .sort((a, b) => (SEVERITY_RANK[a] ?? 2) - (SEVERITY_RANK[b] ?? 2))[0];
}

async function main() {
  const sentinelMap = JSON.parse(
    await readFile("content/sentinel/rules-by-technique.json", "utf8")
  ) as Record<string, RuleEntry[]>;
  const elasticMap = JSON.parse(
    await readFile("content/sentinel/elastic-rules-by-technique.json", "utf8")
  ) as Record<string, RuleEntry[]>;

  const files = (await readdir(CONTENT_DIR)).filter((f) => f.endsWith(".yaml"));
  let kqlEnriched = 0;
  let esqlEnriched = 0;
  let priorityBumped = 0;
  let noMatch = 0;

  for (const file of files) {
    const filePath = join(CONTENT_DIR, file);
    const raw = await readFile(filePath, "utf8");
    const doc = YAML.parseDocument(raw);

    const techniqueId = String(doc.get("technique_id"));
    const status = String(doc.get("status"));

    const kqlRules = ruleFor(techniqueId, sentinelMap).slice(0, 3);
    const esqlRules = ruleFor(techniqueId, elasticMap).slice(0, 2);

    if (kqlRules.length > 0) {
      const kqlNodes = kqlRules.map((r) => ({
        name: `${r.ruleId} — ${r.name}`,
        description: `${r.description} (Source: ${sourceLabel(r.source)}${
          r.specificTechnique !== techniqueId ? `, mapped via sub-technique ${r.specificTechnique}` : ""
        }.)`,
        query: r.query,
      }));
      doc.setIn(["queries", "kql"], kqlNodes);
      kqlEnriched += 1;
    }

    if (esqlRules.length > 0) {
      const esqlNodes = esqlRules.map((r) => ({
        name: `${r.ruleId} — ${r.name}`,
        description: `(${r.language?.toUpperCase() ?? "EQL"}) ${r.description} (Source: ${sourceLabel(r.source)}${
          r.specificTechnique !== techniqueId ? `, mapped via sub-technique ${r.specificTechnique}` : ""
        }.)`,
        query: r.query,
      }));
      doc.setIn(["queries", "esql"], esqlNodes);
      esqlEnriched += 1;
    }

    const topRule = kqlRules[0] ?? esqlRules[0];
    if (topRule) {
      const genericSteps = doc.getIn(["investigation_steps", "generic"]);
      if (YAML.isSeq(genericSteps)) {
        genericSteps.add(`Real detection reference: "${topRule.name}" -- ${topRule.description}`);
      }
    } else {
      noMatch += 1;
    }

    if (status === "draft") {
      const severity = bestSeverity([...kqlRules, ...esqlRules]);
      if (severity && SEVERITY_TO_PRIORITY[severity]) {
        const mapped = SEVERITY_TO_PRIORITY[severity];
        if (doc.get("priority") !== mapped) {
          doc.set("priority", mapped);
          priorityBumped += 1;
        }
      }
    }

    await writeFile(filePath, doc.toString());
  }

  console.log(`Processed ${files.length} packs:`);
  console.log(`  ${kqlEnriched} got real Sentinel/Bell KQL`);
  console.log(`  ${esqlEnriched} got real Elastic EQL/ES|QL/Kuery`);
  console.log(`  ${priorityBumped} draft-tier packs had priority adjusted from real rule severity`);
  console.log(`  ${noMatch} packs had no real rule match at all (kept generic placeholder KQL)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
