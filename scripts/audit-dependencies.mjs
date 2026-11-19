import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8" }).trim().split("\n");
const roots = [...new Set(files.filter(p => p.split("/").at(-1) === "package.json" && !p.includes("node_modules/") && !p.includes(".upstream/")).map(p => p.slice(0, -"package.json".length)))];
// Workspace dependencies are included in their parent lockfile audit.
const workspaceRoots = new Set(roots.flatMap(root => {
  const manifest = JSON.parse(readFileSync(join(root || ".", "package.json"), "utf8"));
  return (manifest.workspaces ?? []).map(workspace => `${root}${workspace}/`);
}));
const out = "security-reports";
mkdirSync(out, { recursive: true });
let failures = 0;
const rows = [];
for (const root of roots) {
  if (workspaceRoots.has(root)) continue;
  check(root);
}
writeFileSync(join(out, "npm-summary.json"), JSON.stringify(rows, null, 2));
process.exitCode = failures ? 1 : 0;

function check(root, label = root.replace(/\/$/, "")) {
  const run = spawnSync("npm", ["audit", "--json", "--ignore-scripts"], { cwd: root || ".", encoding: "utf8", timeout: 180000 });
  let report;
  try { report = JSON.parse(run.stdout); } catch { console.error(`${label}: audit failed to return JSON`); failures++; return; }
  writeFileSync(join(out, label.replaceAll("/", "__") + ".json"), JSON.stringify(report, null, 2));
  if (report.error || !report.metadata?.vulnerabilities) { console.error(`${label}: registry audit failed`); failures++; return; }
  // Every reported advisory blocks CI, including low and moderate severity.
  const blocked = Object.keys(report.vulnerabilities ?? {});
  rows.push({ project: label, counts: report.metadata.vulnerabilities, blocked });
  console.log(`${label}: ${JSON.stringify(report.metadata.vulnerabilities)}; blocked=${blocked.length}`);
  if (blocked.length || run.status !== 0 || run.error) failures++;
}
