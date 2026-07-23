// Generates a "draft" recommendation pack (status: draft -> amber tier on the matrix,
// not the purple "complete" tier the 10 flagship hand-authored packs get) for every
// top-level ATT&CK technique that doesn't have a pack yet.
//
// Real data: technique id/name/description/platforms/tactics from the official MITRE
// STIX bundle, D3FEND countermeasure id/name/category from d3fend.mitre.org's own API
// (same source as scripts/fetch-d3fend-mapping.ts). Templated data: the SOC-facing
// operational sections (investigation steps, KQL stub, escalation criteria, etc.) --
// these are honestly generic rather than hand-tuned per technique, which is exactly
// what status: draft signals to a reader of the matrix.
//
// Usage: npx tsx scripts/generate-draft-packs.ts
// Optional: MITRE_STIX_PATH=<local cached bundle> to avoid re-downloading ~50MB.

import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CONTENT_DIR = join(ROOT, "content/recommendations");
const STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json";

interface StixExternalRef {
  source_name: string;
  external_id?: string;
}
interface StixTactic {
  type: "x-mitre-tactic";
  name: string;
  x_mitre_shortname: string;
  external_references: StixExternalRef[];
}
interface StixAttackPattern {
  type: "attack-pattern";
  name: string;
  description: string;
  revoked?: boolean;
  x_mitre_deprecated?: boolean;
  x_mitre_is_subtechnique?: boolean;
  x_mitre_domains?: string[];
  x_mitre_platforms?: string[];
  external_references: StixExternalRef[];
  kill_chain_phases?: { kill_chain_name: string; phase_name: string }[];
}
type StixObject = StixTactic | StixAttackPattern | { type: string };
interface StixBundle {
  objects: StixObject[];
}

function mitreId(refs: StixExternalRef[]): string | undefined {
  return refs.find((r) => r.source_name === "mitre-attack")?.external_id;
}

async function loadBundle(): Promise<StixBundle> {
  const cachePath = process.env.MITRE_STIX_PATH;
  if (cachePath) {
    console.log(`Reading cached STIX bundle from ${cachePath}`);
    return JSON.parse(await readFile(cachePath, "utf8"));
  }
  console.log(`Fetching official MITRE ATT&CK Enterprise STIX bundle...`);
  const res = await fetch(STIX_URL);
  if (!res.ok) throw new Error(`Failed to fetch STIX bundle: ${res.status}`);
  return (await res.json()) as StixBundle;
}

interface SparqlBinding {
  def_tech_id?: { value: string };
  def_tech_label?: { value: string };
  def_tactic_label?: { value: string };
}
interface D3fendMapping {
  id: string;
  name: string;
  category: string;
}

async function fetchD3fendMappings(techniqueId: string): Promise<D3fendMapping[]> {
  const url = `https://d3fend.mitre.org/api/offensive-technique/attack/${techniqueId}.json`;
  const res = await fetch(url);
  if (!res.ok) return [];
  const data = (await res.json()) as { off_to_def: { results: { bindings: SparqlBinding[] } } };
  const seen = new Map<string, D3fendMapping>();
  for (const b of data.off_to_def.results.bindings) {
    const id = b.def_tech_id?.value;
    const name = b.def_tech_label?.value;
    const category = b.def_tactic_label?.value;
    if (!id || !name || !category) continue;
    if (!seen.has(id)) seen.set(id, { id, name, category });
  }
  return Array.from(seen.values());
}

const CATEGORY_ORDER = ["Detect", "Harden", "Evict", "Isolate", "Restore", "Deceive", "Model"];

function pickMappings(all: D3fendMapping[]): D3fendMapping[] {
  const picked: D3fendMapping[] = [];
  for (const category of CATEGORY_ORDER) {
    const match = all.find((m) => m.category === category && !picked.includes(m));
    if (match) picked.push(match);
    if (picked.length >= 4) break;
  }
  return picked;
}

function practicalAction(name: string, category: string): string {
  switch (category) {
    case "Detect":
      return `Monitor for ${name} indicators relevant to this technique.`;
    case "Harden":
      return `Apply ${name} to reduce this technique's viability before an incident occurs.`;
    case "Evict":
      return `Use ${name} to remove the adversary's foothold once this technique is confirmed.`;
    case "Isolate":
      return `Apply ${name} to contain the blast radius once this technique is observed.`;
    case "Restore":
      return `Use ${name} to recover affected systems or data after containment.`;
    case "Deceive":
      return `Deploy ${name} to detect and mislead an adversary attempting this technique.`;
    case "Model":
      return `Use ${name} to establish a baseline that makes this technique's deviations easier to spot.`;
    default:
      return `Apply ${name} as part of the response to this technique.`;
  }
}

function defaultTooling(name: string): string[] {
  const lower = name.toLowerCase();
  if (/(password|credential|account|mfa|multi-factor)/.test(lower)) return ["Entra ID"];
  if (/email/.test(lower)) return ["Defender for Office 365"];
  if (/(network|traffic|connection|session)/.test(lower)) return ["Sentinel", "Defender for Endpoint"];
  return ["Defender for Endpoint"];
}

function firstSentences(description: string, maxLen = 500): string {
  const clean = description.replace(/\(Citation:[^)]*\)/g, "").replace(/\s+/g, " ").trim();
  if (clean.length <= maxLen) return clean;
  const cut = clean.slice(0, maxLen);
  const lastPeriod = cut.lastIndexOf(". ");
  return (lastPeriod > 100 ? cut.slice(0, lastPeriod + 1) : cut) + "..";
}

async function main() {
  const bundle = await loadBundle();

  const tacticsByShortname = new Map<string, { id: string; name: string }>();
  for (const obj of bundle.objects) {
    if (obj.type !== "x-mitre-tactic") continue;
    const t = obj as StixTactic;
    const id = mitreId(t.external_references);
    if (id) tacticsByShortname.set(t.x_mitre_shortname, { id, name: t.name });
  }

  const existing = new Set(
    (await readdir(CONTENT_DIR)).filter((f) => f.endsWith(".yaml")).map((f) => f.replace(/\.yaml$/, ""))
  );

  const candidates: StixAttackPattern[] = [];
  for (const obj of bundle.objects) {
    if (obj.type !== "attack-pattern") continue;
    const ap = obj as StixAttackPattern;
    if (ap.revoked || ap.x_mitre_deprecated) continue;
    if (!ap.x_mitre_domains?.includes("enterprise-attack")) continue;
    if (ap.x_mitre_is_subtechnique) continue;
    const id = mitreId(ap.external_references);
    if (!id || existing.has(id)) continue;
    candidates.push(ap);
  }

  console.log(`${candidates.length} techniques need a draft pack (${existing.size} already covered).`);

  await mkdir(CONTENT_DIR, { recursive: true });

  const CONCURRENCY = 6;
  let done = 0;
  let fallbacks = 0;

  async function processOne(ap: StixAttackPattern) {
    const id = mitreId(ap.external_references)!;
    const tactics = Array.from(
      new Set(
        (ap.kill_chain_phases ?? [])
          .filter((p) => p.kill_chain_name === "mitre-attack")
          .map((p) => tacticsByShortname.get(p.phase_name)?.name)
          .filter((n): n is string => Boolean(n))
      )
    );
    const platforms = ap.x_mitre_platforms && ap.x_mitre_platforms.length > 0 ? ap.x_mitre_platforms : ["Windows"];

    let mappings = pickMappings(await fetchD3fendMappings(id));
    if (mappings.length === 0) {
      fallbacks += 1;
      mappings = [{ id: "D3-NTA", name: "Network Traffic Analysis", category: "Detect" }];
    }

    const pack = {
      technique_id: id,
      name: ap.name,
      priority: "medium",
      status: "draft",
      version: "0.1.0",
      last_reviewed: new Date().toISOString().slice(0, 10),
      generated_by: "SOC Response Atlas by Basyrix",
      tactics,
      platforms,
      summary: firstSentences(ap.description),
      soc_recommendation: `Investigate ${ap.name} activity in the context of ${tactics.join(
        "/"
      )}: confirm scope, affected host/identity, and whether it matches expected administrative behaviour before deciding this is benign.`,
      d3fend_mappings: mappings.map((m) => ({
        id: m.id,
        name: m.name,
        relationship: m.category.toLowerCase(),
        practical_action: practicalAction(m.name, m.category),
        tooling: defaultTooling(m.name),
      })),
      investigation_steps: {
        microsoft: [
          "Review Defender for Endpoint / Defender XDR alerts and timeline for the affected host or identity.",
          "Check Sentinel analytics rules and incidents correlated with this technique.",
          "Review Entra ID sign-in and audit logs if the technique involves an identity or cloud resource.",
        ],
        generic: [
          `Confirm whether the observed ${ap.name.toLowerCase()} activity matches expected administrative or application behaviour.`,
          "Identify the host, account, or resource where the activity occurred and its business criticality.",
          "Check for related alerts before and after this activity to reconstruct the broader intrusion timeline.",
        ],
      },
      evidence_to_collect: [
        "Host or resource affected",
        "Account or identity involved",
        "Timestamp of the activity",
        "Related process, file, or network artifact",
        "Any preceding or follow-on alerts",
      ],
      response_actions: [
        {
          name: "Contain the affected host or account",
          category: "Containment",
          risk: "Medium",
          automation_safe: false,
          approval_required: true,
          tool: "Defender for Endpoint / Entra ID",
          notes: "Requires approval -- confirm malicious intent before isolating a host or disabling an account.",
        },
        {
          name: "Collect and preserve evidence",
          category: "Investigation",
          risk: "Low",
          automation_safe: true,
          approval_required: false,
          tool: "Defender for Endpoint",
          notes: "Safe -- read-only evidence collection.",
        },
      ],
      queries: {
        kql: [
          {
            name: `Starting point for ${id}`,
            description: "Generic starting query -- tune to the specific data source relevant to this technique.",
            query: `DeviceEvents\n| where TimeGenerated > ago(24h)\n| where ActionType has "<tune to ${id}>"`,
          },
        ],
        spl: [],
        esql: [],
      },
      automation: {
        safe: [
          "Add recommendation as Sentinel incident comment.",
          "Run enrichment queries.",
          "Create ServiceNow SecOps task.",
        ],
        approval_required: [
          "Contain or disable the affected host/account.",
          "Any change to production configuration.",
        ],
      },
      escalation_criteria: [
        `${ap.name} activity observed on a privileged account or critical system.`,
        "Activity follows or precedes other suspicious behaviour in the same investigation.",
        "Automated triage cannot confidently rule out malicious intent.",
      ],
      false_positive_considerations: [
        "Legitimate administrative or maintenance activity matching this pattern.",
        "Approved security testing or red team exercise.",
        "Known benign software producing similar telemetry.",
      ],
      confluence: {
        title: `${id} - ${ap.name} Response Guidance`,
        labels: ["mitre", "attack", "d3fend", "secops", "basyrix"],
        sections: [
          "summary",
          "d3fend_mappings",
          "investigation_steps",
          "response_actions",
          "queries",
          "automation",
          "escalation_criteria",
          "false_positive_considerations",
        ],
      },
    };

    await writeFile(join(CONTENT_DIR, `${id}.yaml`), YAML.stringify(pack, { lineWidth: 0 }));
    done += 1;
    if (done % 20 === 0) console.log(`  ${done}/${candidates.length} done...`);
  }

  for (let i = 0; i < candidates.length; i += CONCURRENCY) {
    const batch = candidates.slice(i, i + CONCURRENCY);
    await Promise.all(batch.map(processOne));
  }

  console.log(`Done. Wrote ${done} draft packs (${fallbacks} used the generic D3FEND fallback).`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
