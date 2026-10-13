import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, copyFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8" }).trim().split("\n");
const roots = [...new Set(files.filter(p => p.split("/").at(-1) === "package.json" && !p.includes("node_modules/") && !p.includes(".upstream/")).map(p => p.slice(0, -"package.json".length)))];
const out = "security-reports";
mkdirSync(out, { recursive: true });
let failures = 0;
const rows = [];
for (const root of roots) {
  if (root === "integrations/gods-eye-view/") continue;
  check(root);
}
const upstream = mkdtempSync(join(tmpdir(), "basyrix-upstream-audit-"));
try {
  copyFileSync("integrations/gods-eye-view/upstream-package.json", join(upstream, "package.json"));
  copyFileSync("integrations/gods-eye-view/upstream-package-lock.json", join(upstream, "package-lock.json"));
  check(upstream, "integrations/gods-eye-view/upstream");
} finally { rmSync(upstream, { recursive: true, force: true }); }
writeFileSync(join(out, "npm-summary.json"), JSON.stringify(rows, null, 2));
process.exitCode = failures ? 1 : 0;

function leaves(name, vulnerabilities, seen = new Set()) {
  if (seen.has(name)) return [];
  seen.add(name);
  return (vulnerabilities[name]?.via ?? []).flatMap(item => typeof item === "string" ? leaves(item, vulnerabilities, seen) : [item]);
}
function check(root, label = root.replace(/\/$/, "")) {
  const run = spawnSync("npm", ["audit", "--json", "--ignore-scripts"], { cwd: root || ".", encoding: "utf8", timeout: 180000 });
  let report;
  try { report = JSON.parse(run.stdout); } catch { console.error(`${label}: audit failed to return JSON`); failures++; return; }
  writeFileSync(join(out, label.replaceAll("/", "__") + ".json"), JSON.stringify(report, null, 2));
  if (report.error || !report.metadata?.vulnerabilities) { console.error(`${label}: registry audit failed`); failures++; return; }
  const graph = report.vulnerabilities ?? {};
  const blocked = [];
  const excepted = [];
  for (const [name, item] of Object.entries(graph)) {
    if (!["high", "critical"].includes(item.severity)) continue;
    const advisories = leaves(name, graph);
    // One documented, time-bounded exception: no upstream fix exists, and the
    // affected glob patterns are trusted build/lint inputs, not request data.
    const allowed = label === "marketing" && Date.now() < Date.parse("2026-11-13T00:00:00Z") && advisories.length > 0 && advisories.every(a => a.name === "braces" && a.url?.toLowerCase().endsWith("ghsa-vfj7-8cjw-p6xm"));
    (allowed ? excepted : blocked).push(name);
  }
  rows.push({ project: label, counts: report.metadata.vulnerabilities, blocked, temporaryException: excepted });
  console.log(`${label}: ${JSON.stringify(report.metadata.vulnerabilities)}; blocked=${blocked.length}; documented braces exception=${excepted.length}`);
  if (blocked.length) failures++;
}
