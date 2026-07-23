// Parses the fully-documented rule write-ups from the private
// murtazaraj786/baseline-detection-rules repo (the prose companion to the KQL
// already imported from ms-sentinel-as-code -- same GEN-* rule IDs). Extracts
// the metadata table, description, investigation guide, response actions,
// false positives, evidence collection, and escalation sections into a
// technique_id -> DocumentedRule map for
// scripts/enrich-packs-with-baseline-docs.ts to fold in.
//
// Two heading vocabularies exist in the source repo (~83 files use the plain
// "## Investigation Guide" / "## Response Actions" style, ~15 use a Roman-
// numeral template like "## VII. Containment & Mitigation") -- both are
// normalized through the same synonym map below.
//
// Usage: BASELINE_DOCS_PATH=/workspace/baseline-detection-rules npx tsx scripts/import-baseline-docs.ts

import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

const REPO_PATH = process.env.BASELINE_DOCS_PATH ?? "/workspace/baseline-detection-rules";
const OUTPUT_PATH = "content/sentinel/baseline-docs-by-technique.json";

type Bucket = "investigation" | "response_actions" | "false_positives" | "evidence" | "escalation";

const SECTION_SYNONYMS: Record<Bucket, string[]> = {
  investigation: ["investigation guide", "detection"],
  response_actions: [
    "response actions",
    "containment & mitigation",
    "containment and mitigation",
    "checklist / quick reference",
    "checklist quick reference",
    "recommended follow-up",
  ],
  false_positives: ["false positives"],
  evidence: ["evidence collection"],
  escalation: ["escalation matrix", "notification & escalation", "notification and escalation"],
};

interface DocumentedRule {
  ruleId: string;
  title: string;
  severity?: string;
  priority?: string;
  description: string;
  investigationSteps: string[];
  responseActions: { name: string; detail: string; category: string }[];
  falsePositives: string[];
  evidence: string[];
  escalation: string[];
  specificTechnique: string;
}

function normalizeHeading(h: string): string {
  return h
    .replace(/^#+\s*/, "")
    .replace(/^[IVXLC]+\.\s*/i, "")
    .toLowerCase()
    .trim();
}

function bucketFor(heading: string): Bucket | undefined {
  const norm = normalizeHeading(heading);
  for (const [bucket, synonyms] of Object.entries(SECTION_SYNONYMS) as [Bucket, string[]][]) {
    if (synonyms.some((s) => norm.includes(s))) return bucket;
  }
  return undefined;
}

function extractTableRows(body: string): string[] {
  const lines = body.split("\n").filter((l) => l.trim().startsWith("|"));
  if (lines.length < 2) return [];
  const rows = lines.slice(2); // skip header + separator row
  const items: string[] = [];
  for (const row of rows) {
    const cells = row
      .split("|")
      .map((c) => c.replace(/\*\*/g, "").replace(/`/g, "").trim())
      .filter((c) => c.length > 0);
    if (cells.length === 0) continue;
    items.push(cells.length > 1 ? `${cells[0]} — ${cells[1]}` : cells[0]);
  }
  return items;
}

function extractListItems(body: string): string[] {
  const lines = body.split("\n");
  const items: string[] = [];
  for (const line of lines) {
    const m = line.match(/^\s*(?:-\s*\[[ xX]\]|-|\*|\d+\.)\s+(.+)$/);
    if (!m) continue;
    const text = m[1]
      .replace(/\*\*/g, "")
      .replace(/`/g, "")
      .trim();
    if (text.length > 3) items.push(text);
  }
  return items.length > 0 ? items : extractTableRows(body);
}

function categorizeAction(subheading: string): string {
  if (/immediate/i.test(subheading)) return "Containment";
  if (/within|hour/i.test(subheading)) return "Eradication";
  if (/recovery/i.test(subheading)) return "Recovery";
  return "Response";
}

function parseResponseActions(body: string): { name: string; detail: string; category: string }[] {
  const lines = body.split("\n");
  let currentCategory = "Response";
  const actions: { name: string; detail: string; category: string }[] = [];
  for (const line of lines) {
    const boldHeading = line.match(/^\*\*([^*]+)\*\*\s*$/);
    if (boldHeading) {
      currentCategory = categorizeAction(boldHeading[1]);
      continue;
    }
    const item = line.match(/^\s*-\s*\[[ xX]\]\s*(?:\*\*([^*]+)\*\*)?\s*[—-]?\s*(.*)$/);
    if (item) {
      const name = (item[1] ?? item[2].slice(0, 60)).replace(/`/g, "").trim();
      const detail = item[2].replace(/`/g, "").trim() || name;
      if (name) actions.push({ name, detail, category: currentCategory });
    }
  }
  return actions;
}

function parseFile(raw: string, relPath: string): DocumentedRule[] {
  const titleMatch = raw.match(/^#\s+(.+)$/m);
  const ruleIdMatch = raw.match(/\*\*Rule ID\*\*\s*\|\s*`?([A-Z0-9-]+)`?/);
  const techniqueMatch = raw.match(/\*\*MITRE Technique\*\*\s*\|\s*([^|]+)\|/);
  const severityMatch = raw.match(/\*\*Severity\*\*\s*\|\s*\*{0,2}([A-Za-z]+)\*{0,2}\s*\|/);
  const priorityMatch = raw.match(/\*\*Priority\*\*\s*\|\s*\*{0,2}(P\d)\*{0,2}\s*\|/);

  if (!ruleIdMatch || !techniqueMatch) return [];
  const techniques = Array.from(techniqueMatch[1].matchAll(/T\d{4}(?:\.\d{3})?/g)).map((m) => m[0]);
  if (techniques.length === 0) return [];

  const ruleId = ruleIdMatch[1];
  const title = titleMatch?.[1].replace(/^GEN-[A-Z]+-\d+\s*[—-]\s*/, "").trim() ?? ruleId;

  // Split into ## sections.
  const sectionSplits = raw.split(/^##\s+/m).slice(1);
  const buckets: Record<Bucket, string> = {
    investigation: "",
    response_actions: "",
    false_positives: "",
    evidence: "",
    escalation: "",
  };
  let description = "";
  for (const section of sectionSplits) {
    const [headingLine, ...rest] = section.split("\n");
    const body = rest.join("\n");
    if (normalizeHeading(headingLine).includes("description") || normalizeHeading(headingLine).includes("executive summary")) {
      if (!description) description = body.split(/\n{2,}/)[0].replace(/\s+/g, " ").trim();
      continue;
    }
    const bucket = bucketFor(headingLine);
    if (bucket) buckets[bucket] += `\n${body}`;
  }

  const investigationSteps = extractListItems(buckets.investigation).slice(0, 8);
  const responseActions = parseResponseActions(buckets.response_actions).slice(0, 8);
  const falsePositives = extractListItems(buckets.false_positives).slice(0, 6);
  const evidence = extractListItems(buckets.evidence).slice(0, 8);
  const escalation = extractListItems(buckets.escalation).slice(0, 6);

  if (investigationSteps.length === 0 && responseActions.length === 0) return [];

  return techniques.map((t) => ({
    ruleId,
    title,
    severity: severityMatch?.[1],
    priority: priorityMatch?.[1],
    description,
    investigationSteps,
    responseActions,
    falsePositives,
    evidence,
    escalation,
    specificTechnique: t,
  }));
}

async function main() {
  const genericDirs = (await readdir(REPO_PATH, { withFileTypes: true }))
    .filter((e) => e.isDirectory() && !e.name.startsWith("."))
    .map((e) => join(REPO_PATH, e.name, "generic"));

  const byTechnique = new Map<string, DocumentedRule[]>();
  let filesRead = 0;
  let filesParsed = 0;

  for (const dir of genericDirs) {
    let files: string[];
    try {
      files = (await readdir(dir)).filter((f) => f.endsWith(".md"));
    } catch {
      continue;
    }
    for (const file of files) {
      filesRead += 1;
      const raw = await readFile(join(dir, file), "utf8");
      const rules = parseFile(raw, join(dir, file));
      if (rules.length > 0) filesParsed += 1;
      for (const r of rules) {
        const parent = r.specificTechnique.split(".")[0];
        const list = byTechnique.get(parent) ?? [];
        list.push(r);
        byTechnique.set(parent, list);
      }
    }
  }

  const output = Object.fromEntries(byTechnique);
  await mkdir("content/sentinel", { recursive: true });
  await writeFile(OUTPUT_PATH, JSON.stringify(output, null, 2));

  console.log(`Read ${filesRead} generic doc files, successfully parsed ${filesParsed}.`);
  console.log(`Wrote ${OUTPUT_PATH}: ${byTechnique.size} techniques covered.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
