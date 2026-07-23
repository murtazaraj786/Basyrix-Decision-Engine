// Folds the fully-documented rule write-ups imported by
// scripts/import-baseline-docs.ts into each matched pack: real Microsoft-
// specific investigation steps, real structured response actions, real
// false-positive scenarios, evidence to collect, and escalation criteria --
// replacing the templated/generic versions wherever real content exists.
// A pack that gets real investigation steps or response actions from this
// source is promoted from status: draft to status: complete (amber -> purple
// on the matrix), since this is genuinely hand-authored operational
// guidance, not templated filler.
//
// Usage: npx tsx scripts/enrich-packs-with-baseline-docs.ts

import { readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import YAML from "yaml";

const CONTENT_DIR = "content/recommendations";
const TECHNIQUE_ALIASES: Record<string, string> = { T1685: "T1562" };

interface ResponseActionDoc {
  name: string;
  detail: string;
  category: string;
}
interface DocumentedRule {
  ruleId: string;
  title: string;
  severity?: string;
  priority?: string;
  description: string;
  investigationSteps: string[];
  responseActions: ResponseActionDoc[];
  falsePositives: string[];
  evidence: string[];
  escalation: string[];
  specificTechnique: string;
}

const PRIORITY_MAP: Record<string, string> = { P1: "high", P2: "medium", P3: "low" };
const SEVERITY_MAP: Record<string, string> = { critical: "high", high: "high", medium: "medium", low: "low" };

function docFor(technique: string, map: Record<string, DocumentedRule[]>): DocumentedRule | undefined {
  const list = map[technique] ?? (TECHNIQUE_ALIASES[technique] ? map[TECHNIQUE_ALIASES[technique]] : undefined);
  return list?.[0];
}

function toolFor(text: string): string {
  if (/entra/i.test(text)) return "Entra ID";
  if (/graph/i.test(text)) return "Microsoft Graph";
  if (/mde|defender for endpoint|live response/i.test(text)) return "Defender for Endpoint";
  if (/defender for identity|mdi/i.test(text)) return "Defender for Identity";
  if (/defender for office|mdo/i.test(text)) return "Defender for Office 365";
  if (/sentinel/i.test(text)) return "Sentinel";
  return "See investigation guide";
}

function riskFor(text: string): string {
  if (/krbtgt|domain admin|tenant-wide|all password|entire tenant/i.test(text)) return "High";
  if (/isolate|disable|revoke|reset|purge|rotate|rebuild|block/i.test(text)) return "Medium";
  return "Low";
}

function toResponseAction(a: ResponseActionDoc) {
  const text = `${a.name} ${a.detail}`;
  const risk = riskFor(text);
  const automationSafe = risk === "Low" && /review|notify|record|submit|document|open|check|confirm/i.test(text);
  const base = {
    name: a.name,
    category: a.category,
    risk,
    automation_safe: automationSafe,
    approval_required: !automationSafe,
    tool: toolFor(text),
  };
  return a.detail !== a.name ? { ...base, notes: a.detail } : base;
}

async function main() {
  const docsMap = JSON.parse(
    await readFile("content/sentinel/baseline-docs-by-technique.json", "utf8")
  ) as Record<string, DocumentedRule[]>;

  const files = (await readdir(CONTENT_DIR)).filter((f) => f.endsWith(".yaml"));
  let investigationEnriched = 0;
  let responseEnriched = 0;
  let fpEnriched = 0;
  let promoted = 0;
  let priorityAdjusted = 0;

  for (const file of files) {
    const filePath = join(CONTENT_DIR, file);
    const raw = await readFile(filePath, "utf8");
    const doc = YAML.parseDocument(raw);
    const techniqueId = String(doc.get("technique_id"));
    const rule = docFor(techniqueId, docsMap);
    if (!rule) continue;

    let gotSomething = false;

    if (rule.investigationSteps.length > 0) {
      doc.setIn(["investigation_steps", "microsoft"], rule.investigationSteps);
      investigationEnriched += 1;
      gotSomething = true;
    }

    if (rule.responseActions.length > 0) {
      doc.set("response_actions", rule.responseActions.map(toResponseAction));
      responseEnriched += 1;
      gotSomething = true;
    }

    if (rule.falsePositives.length > 0) {
      doc.set("false_positive_considerations", rule.falsePositives);
      fpEnriched += 1;
    }

    if (rule.evidence.length > 0) {
      doc.set("evidence_to_collect", rule.evidence);
    }

    if (rule.escalation.length > 0) {
      doc.set("escalation_criteria", rule.escalation);
    }

    const status = String(doc.get("status"));
    if (gotSomething && status === "draft") {
      doc.set("status", "complete");
      promoted += 1;
    }

    const mappedPriority =
      (rule.priority && PRIORITY_MAP[rule.priority]) ??
      (rule.severity && SEVERITY_MAP[rule.severity.toLowerCase()]);
    if (mappedPriority && status === "draft" && doc.get("priority") !== mappedPriority) {
      doc.set("priority", mappedPriority);
      priorityAdjusted += 1;
    }

    await writeFile(filePath, doc.toString());
  }

  console.log(`Processed ${files.length} packs:`);
  console.log(`  ${investigationEnriched} got real documented investigation steps`);
  console.log(`  ${responseEnriched} got real documented response actions`);
  console.log(`  ${fpEnriched} got real documented false-positive scenarios`);
  console.log(`  ${promoted} draft-tier packs promoted to status: complete`);
  console.log(`  ${priorityAdjusted} draft-tier packs had priority adjusted from documented P1/P2/P3 or severity`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
