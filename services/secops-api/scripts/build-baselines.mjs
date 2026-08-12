#!/usr/bin/env node
/**
 * Extracts the Microsoft security baselines held in the SecurityBaselines repo into a typed
 * catalog this Worker can serve (src/baselines.generated.ts).
 *
 * SecurityBaselines is a separate repository with no shared runtime, so nothing here can be
 * read at request time -- a Worker has no filesystem and the two repos deploy independently.
 * The catalog is therefore generated ahead of time and committed, with a sha256 per source
 * file and the source repo's commit recorded in the header, so a drifted catalog is provable
 * rather than merely suspected: re-run with --check to fail when the two have diverged.
 *
 * This script extracts *facts* only -- what each baseline file is, what it configures, where
 * it came from. Every judgment (severity, which posture policy an item backs, which
 * compliance control that services) lives in the hand-written src/baselines.ts, so a
 * regeneration can never silently rewrite a security judgment somebody signed off on.
 *
 *   node scripts/build-baselines.mjs --source ../../../SecurityBaselines
 *   node scripts/build-baselines.mjs --source ../../../SecurityBaselines --check
 */

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_SOURCE = resolve(HERE, "../../../../SecurityBaselines");
const DEFAULT_OUT = resolve(HERE, "../src/baselines.generated.ts");

function arg(name, fallback) {
  const index = process.argv.indexOf(name);
  return index === -1 ? fallback : process.argv[index + 1];
}

const SOURCE_ROOT = resolve(arg("--source", DEFAULT_SOURCE));
const OUT_PATH = resolve(arg("--out", DEFAULT_OUT));
const CHECK_ONLY = process.argv.includes("--check");

/* ---------------- file helpers ---------------- */

function walk(dir, predicate) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return [];
  }
  const out = [];
  for (const entry of entries.sort()) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walk(full, predicate));
    else if (predicate(full)) out.push(full);
  }
  return out;
}

/**
 * Intune's own export tooling writes UTF-16LE-with-BOM for most policies, UTF-8-with-BOM for
 * some, and plain UTF-8 for a couple. Reading them all as UTF-8 yields NUL-separated mojibake
 * that still JSON.parses on some engines and silently produces garbage names, so the encoding
 * is decided from the BOM rather than assumed.
 */
function readTextFile(path) {
  const raw = readFileSync(path);
  if (raw[0] === 0xff && raw[1] === 0xfe) return { text: raw.subarray(2).toString("utf16le"), raw };
  if (raw[0] === 0xfe && raw[1] === 0xff) {
    const swapped = Buffer.from(raw.subarray(2));
    swapped.swap16();
    return { text: swapped.toString("utf16le"), raw };
  }
  if (raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) return { text: raw.subarray(3).toString("utf8"), raw };
  return { text: raw.toString("utf8"), raw };
}

function provenance(path, raw) {
  return {
    path: relative(SOURCE_ROOT, path).split("\\").join("/"),
    bytes: raw.length,
    sha256: createHash("sha256").update(raw).digest("hex"),
  };
}

function slug(value) {
  return String(value)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function collapse(value) {
  return String(value ?? "").replace(/\s+/g, " ").trim();
}

function learnUrls(text) {
  return [...new Set((text.match(/https:\/\/[^\s)"'<>,]+/g) ?? []).map((url) => url.replace(/[.,]$/, "")))].slice(0, 4);
}

/* ---------------- Intune ---------------- */

const INTUNE_CATEGORY_LABELS = {
  CompliancePolicies: "Compliance policy",
  SettingsCatalog: "Settings catalog profile",
  DeviceConfiguration: "Device configuration profile",
  UpdatePolicies: "Update ring",
  DriverUpdateProfiles: "Driver update profile",
  AppProtection: "App protection policy",
  NativeImport: "Native import profile",
  Scripts: "Platform script",
};

const INTUNE_ENFORCEMENT = {
  CompliancePolicies: "intune_compliance_policy",
  AppProtection: "intune_app_protection",
};

/**
 * OpenIntuneBaseline's filename convention, which every Intune file in the source repo follows:
 *   "<Platform> - OIB - <TypeCode> - <Area> - <D|U> - <Name> - v<version>.json"
 * The D/U segment is the assignment scope (Device vs User), which decides whether a drifted
 * setting is remediated against a machine or a person -- worth keeping rather than flattening
 * into the display name.
 */
function parseIntuneName(fileName) {
  const base = fileName.replace(/\.json$/i, "");
  const version = base.match(/-\s*v([\d.]+)\s*$/)?.[1] ?? null;
  const withoutVersion = version ? base.replace(/-\s*v[\d.]+\s*$/, "").trim() : base;
  const parts = withoutVersion.split(" - ").map((part) => part.trim());
  const scopeIndex = parts.findIndex((part) => part === "D" || part === "U");
  const scope = scopeIndex === -1 ? null : parts[scopeIndex] === "D" ? "device" : "user";
  const area = scopeIndex > 2 ? parts.slice(2, scopeIndex).join(" - ") : null;
  const name = scopeIndex === -1 ? parts.slice(2).join(" - ") || withoutVersion : parts.slice(scopeIndex + 1).join(" - ");
  // The id keeps the OS token and the D/U scope and drops only the boilerplate ("OIB",
  // "Baseline"). Slugging the trailing name alone collided four ways -- Edge/Office/Store all
  // ship a profile called "Security", and iOS/Android both ship "BYOD - App Protection".
  const key = parts.filter((part) => part !== "OIB" && part !== "Baseline").join(" ");
  return { name: name || withoutVersion, area, scope, version, display: withoutVersion, key };
}

function collectIntune(product, root, platformDirs) {
  const items = [];
  for (const platform of platformDirs) {
    for (const path of walk(join(root, platform), (file) => file.toLowerCase().endsWith(".json"))) {
      const { text, raw } = readTextFile(path);
      let json;
      try {
        json = JSON.parse(text);
      } catch (error) {
        throw new Error(`${path}: not valid JSON after decoding (${error.message})`);
      }
      const fileName = path.split("/").pop();
      const parsed = parseIntuneName(fileName);
      const category = path.split("/").find((segment) => segment in INTUNE_CATEGORY_LABELS) ?? "Other";
      // Intune's exports mostly carry an empty `description`, and the Graph type name
      // ("deviceManagementConfigurationPolicy") is identical across every settings-catalog
      // profile, so falling back to it would give 60-odd items the same useless sentence.
      // Composed from the facts on the file instead.
      const settingCount = typeof json.settingCount === "number" ? json.settingCount : Array.isArray(json.settings) ? json.settings.length : null;
      const derived = [
        `${INTUNE_CATEGORY_LABELS[category] ?? category} for ${platform.toLowerCase()}`,
        parsed.area ? `covering ${parsed.area.toLowerCase()}` : null,
        parsed.scope ? `${parsed.scope}-scoped` : null,
        settingCount ? `${settingCount} setting${settingCount === 1 ? "" : "s"}` : null,
      ].filter(Boolean).join(", ");
      const description = collapse(json.description) || `${derived}.`;
      items.push({
        id: `${product}.${slug(platform)}.${slug(category)}.${slug(parsed.key)}`,
        product,
        platform: platform.toLowerCase(),
        category: INTUNE_CATEGORY_LABELS[category] ?? category,
        area: parsed.area,
        name: parsed.display,
        description,
        scope: parsed.scope,
        baseline_version: parsed.version,
        enforcement: INTUNE_ENFORCEMENT[category] ?? "intune_profile",
        graph_type: typeof json["@odata.type"] === "string" ? json["@odata.type"].replace("#microsoft.graph.", "") : null,
        settings_count: settingCount,
        sources: [],
        source: provenance(path, raw),
      });
    }
  }
  return items;
}

/* ---------------- Defender for Endpoint ---------------- */

function collectMdePortal() {
  const path = join(SOURCE_ROOT, "DEFENDER_ENDPOINT/PortalConfigured/mde-portal-settings.yaml");
  const { text, raw } = readTextFile(path);
  const doc = parseYaml(text);
  const prov = provenance(path, raw);
  return (doc?.settings ?? []).map((setting) => ({
    id: `mde.portal.${slug(setting.id ?? setting.name)}`,
    product: "mde",
    platform: null,
    category: collapse(setting.category) || "Defender portal",
    area: collapse(setting.configured_via) || null,
    name: collapse(setting.name),
    description: collapse(setting.rationale),
    scope: null,
    baseline_version: null,
    enforcement: "portal_manifest",
    recommended_value: setting.recommended_value == null ? null : collapse(setting.recommended_value),
    // The source repo tags each portal setting with how well-founded its recommendation is.
    // Carried through verbatim: an "org-specific-no-baseline-value" entry must not end up
    // presented next to a Microsoft-mandated one as though both were settled.
    confidence: collapse(setting.confidence) || null,
    sources: Array.isArray(setting.sources) ? setting.sources.map(collapse) : [],
    source: prov,
  }));
}

/* ---------------- Defender for Cloud Apps ---------------- */

function collectMdca() {
  const items = [];
  for (const path of walk(join(SOURCE_ROOT, "DEFENDER_CLOUD_APPS"), (file) => file.endsWith(".yaml"))) {
    const { text, raw } = readTextFile(path);
    const doc = parseYaml(text);
    if (!Array.isArray(doc)) continue;
    const prov = provenance(path, raw);
    const group = path.split("/").at(-2);
    for (const policy of doc) {
      if (!policy?.name) continue;
      items.push({
        id: `mdca.${slug(group)}.${slug(policy.name.replace(/^MDCA Baseline - /i, ""))}`,
        product: "mdca",
        platform: null,
        category: collapse(policy.policy_type) || collapse(policy.category) || group,
        area: collapse(policy.category) || null,
        name: collapse(policy.name),
        description: collapse(policy.description),
        scope: null,
        baseline_version: null,
        enforcement: policy.built_in === true ? "mdca_built_in_policy" : "mdca_policy_document",
        vendor_severity: collapse(policy.severity) || null,
        deployment_status: collapse(policy.status) || null,
        confidence: collapse(policy.confidence) || null,
        sources: Array.isArray(policy.sources) ? policy.sources.map(collapse) : [],
        source: prov,
      });
    }
  }
  return items;
}

/* ---------------- PowerShell-managed products (MDO, Purview) ---------------- */

/** Pulls the comment-based help block PowerShell itself uses, so the catalog description is the
 * script's own documented intent rather than a filename re-spelled as a sentence. */
function powershellHelp(text) {
  const block = text.match(/<#([\s\S]*?)#>/)?.[1] ?? "";
  const section = (name) => collapse(block.match(new RegExp(`\\.${name}\\s+([\\s\\S]*?)(?=\\n\\s*\\.[A-Z]|$)`))?.[1] ?? "");
  return {
    synopsis: section("SYNOPSIS"),
    description: section("DESCRIPTION"),
    notes: section("NOTES"),
    tiers: /\.PARAMETER\s+Tier/.test(block) ? ["Standard", "Strict"] : null,
    sources: learnUrls(block),
  };
}

function collectPowerShell(product, rootFolder, categoryOf) {
  const items = [];
  for (const path of walk(join(SOURCE_ROOT, rootFolder), (file) => file.endsWith(".ps1"))) {
    if (path.includes("/tests/")) continue;
    const { text, raw } = readTextFile(path);
    const help = powershellHelp(text);
    const fileName = path.split("/").pop().replace(/\.ps1$/, "");
    const name = fileName.replace(/^\d+-/, "").replace(/([a-z])([A-Z])/g, "$1 $2").split("-").join(" ");
    const category = categoryOf(path);
    items.push({
      id: `${product}.${slug(category)}.${slug(fileName.replace(/^\d+-/, ""))}`,
      product,
      platform: null,
      category,
      area: null,
      name: collapse(name),
      description: help.synopsis || help.description.slice(0, 400) || collapse(name),
      scope: null,
      baseline_version: null,
      enforcement: "powershell_script",
      tiers: help.tiers,
      // Every cmdlet the script drives, so an operator can see what authority running it needs
      // before it is wired to an automated remediation.
      cmdlets: [...new Set((text.match(/\b(?:New|Set|Enable|Remove|Add)-[A-Z][A-Za-z0-9]+/g) ?? []))].slice(0, 8),
      sources: help.sources,
      source: provenance(path, raw),
    });
  }
  return items;
}

/* ---------------- assemble ---------------- */

function sourceCommit() {
  try {
    return execFileSync("git", ["-C", SOURCE_ROOT, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

const items = [
  ...collectIntune("intune", join(SOURCE_ROOT, "INTUNE"), ["WINDOWS", "MACOS", "WINDOWS365", "BYOD"]),
  ...collectIntune("mde", join(SOURCE_ROOT, "DEFENDER_ENDPOINT/IntuneDelivered"), ["WINDOWS"]),
  ...collectMdePortal(),
  ...collectMdca(),
  ...collectPowerShell("mdo", "DEFENDER_O365", () => "Exchange Online policy"),
  ...collectPowerShell("purview", "PURVIEW", (path) => path.split("/").at(-2)),
].sort((a, b) => a.id.localeCompare(b.id));

const duplicates = items.map((item) => item.id).filter((id, index, all) => all.indexOf(id) !== index);
if (duplicates.length > 0) throw new Error(`duplicate baseline ids: ${[...new Set(duplicates)].join(", ")}`);
if (items.length === 0) throw new Error(`no baselines found under ${SOURCE_ROOT} -- wrong --source path?`);

const byProduct = {};
for (const item of items) byProduct[item.product] = (byProduct[item.product] ?? 0) + 1;

const header = `// GENERATED FILE -- do not edit by hand.
//
// Extracted from the SecurityBaselines repository by scripts/build-baselines.mjs. Re-run it
// (\`npm run baselines:build -- --source <path to SecurityBaselines>\`) after the source repo
// changes; \`--check\` fails when this file no longer matches the source, which is what makes
// catalog drift detectable instead of invisible.
//
// Facts only. Severity, which posture policy an item backs, and control mappings are hand-held
// judgments and live in baselines.ts, so regenerating can never rewrite a signed-off decision.
//
// Source repo:   github.com/murtazaraj786/SecurityBaselines
// Source commit: ${sourceCommit()}
// Items:         ${items.length} (${Object.entries(byProduct).map(([product, count]) => `${product} ${count}`).join(", ")})

import type { GeneratedBaselineItem } from "./baselines";

export const GENERATED_AT_SOURCE_COMMIT = ${JSON.stringify(sourceCommit())};

export const GENERATED_BASELINE_ITEMS: GeneratedBaselineItem[] = `;

const body = `${JSON.stringify(items, null, 2)};\n`;
const output = `${header}${body}`;

if (CHECK_ONLY) {
  let current = "";
  try {
    current = readFileSync(OUT_PATH, "utf8");
  } catch {
    console.error(`baselines catalog missing at ${OUT_PATH}`);
    process.exit(1);
  }
  // The source commit lands in the header, so a catalog regenerated from an identical tree at a
  // different commit differs textually while saying the same thing. Compare the payload only.
  const payload = (text) => text.slice(text.indexOf("export const GENERATED_BASELINE_ITEMS"));
  if (payload(current) !== payload(output)) {
    console.error("baselines catalog is out of date -- re-run scripts/build-baselines.mjs");
    process.exit(1);
  }
  console.log(`baselines catalog up to date (${items.length} items)`);
} else {
  writeFileSync(OUT_PATH, output);
  console.log(`wrote ${relative(process.cwd(), OUT_PATH)} -- ${items.length} baselines (${Object.entries(byProduct).map(([product, count]) => `${product} ${count}`).join(", ")})`);
}
