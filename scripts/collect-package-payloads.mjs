import { execFileSync } from "node:child_process";
import { readFileSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve, dirname, relative, isAbsolute } from "node:path";
import { createHash } from "node:crypto";

// Collect exact locked registry payloads for antivirus inspection without
// executing package scripts. No credentials or private registry tokens used.
const out = process.argv[2];
if (!out) throw new Error("Payload directory required");
mkdirSync(out, { recursive: true });
const paths = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8" }).trim().split("\n").filter(p => p.endsWith("package-lock.json"));
const pathsForSource = new Set(execFileSync("git", ["ls-files"], { encoding: "utf8" }).trim().split("\n"));
const packages = new Map();
for (const path of paths) {
  const lock = JSON.parse(readFileSync(path, "utf8"));
  for (const item of Object.values(lock.packages ?? {})) {
    // Local replacement packages are scanned as tracked source, not downloaded.
    // Permit only lockfile links whose target manifest is tracked in this repo.
    if (item.link) {
      const target = resolve(dirname(path), item.resolved, "package.json");
      const repoPath = relative(process.cwd(), target).replaceAll("\\", "/");
      if (repoPath.startsWith("../") || isAbsolute(repoPath) || !pathsForSource.has(repoPath)) {
        throw new Error(`Untracked local package link in ${path}`);
      }
      continue;
    }
    if (!item.resolved) continue;
    const url = new URL(item.resolved);
    if (url.protocol !== "https:" || url.hostname !== "registry.npmjs.org") throw new Error(`Non-public-registry dependency in ${path}`);
    if (!item.integrity) throw new Error(`Missing dependency integrity in ${path}`);
    packages.set(item.resolved, item.integrity);
  }
}
let cursor = 0;
const entries = [...packages];
await Promise.all(Array.from({ length: 6 }, async () => {
  while (cursor < entries.length) {
    const [url, integrity] = entries[cursor++];
    const response = await fetch(url, { signal: AbortSignal.timeout(90000), redirect: "error" });
    if (!response.ok) throw new Error(`Package payload fetch failed: ${response.status}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    const tokens = integrity.split(/\s+/);
    const verified = tokens.some(token => {
      const i = token.indexOf("-");
      if (i < 0) return false;
      const algorithm = token.slice(0, i);
      if (!["sha512", "sha384", "sha256"].includes(algorithm)) return false;
      return createHash(algorithm).update(bytes).digest("base64") === token.slice(i + 1);
    });
    if (!verified) throw new Error("Locked package integrity check failed");
    const name = createHash("sha256").update(url).digest("hex") + ".tgz";
    writeFileSync(join(out, name), bytes);
  }
}));
console.log(`Collected ${entries.length} unique, integrity-verified locked npm tarballs for malware scanning.`);
