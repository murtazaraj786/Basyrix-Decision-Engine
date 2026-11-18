import { execFileSync } from "node:child_process";
import { readFileSync, mkdirSync, cpSync, existsSync, writeFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
const root = fileURLToPath(new URL(".", import.meta.url));
const lock = JSON.parse(readFileSync(join(root, "upstream.lock.json")));
if (!/^[a-f0-9]{40}$/.test(lock.commit) || lock.repository !== "https://github.com/bilawalsidhu/gods-eye-view.git") throw new Error("Invalid upstream lock");
const target = join(root, ".upstream");
const run = (args, cwd = target) => execFileSync("git", args, { cwd, stdio: "inherit" });
if (!existsSync(join(target, ".git"))) {
  mkdirSync(target, { recursive: true });
  run(["init"]);
  run(["remote", "add", "origin", lock.repository]);
}
let current = "";
try { current = execFileSync("git", ["rev-parse", "--verify", "HEAD"], { cwd: target, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch {}
if (current !== lock.commit) {
  run(["fetch", "--depth=1", "origin", lock.commit]);
  run(["checkout", "--detach", lock.commit]);
}
cpSync(join(root, "upstream-package.json"), join(target, "package.json"));
cpSync(join(root, "upstream-package-lock.json"), join(target, "package-lock.json"));
mkdirSync(join(target, ".basyrix"), { recursive: true });
// Keep the owned matcher inside the final image, including npm's local symlink.
cpSync(join(root, "vendor/path-patterns"), join(target, ".basyrix/vendor/path-patterns"), { recursive: true });
for (const file of ["vite.config.mjs", "client.js", "theme.css", "bootstrap.js", "maps.js", "commands.js", "symbols.js"]) cpSync(join(root, file), join(target, ".basyrix", file));
console.log(`God's Eye View ${lock.version}, pinned at ${lock.commit}`);

cpSync(join(root, "public"), join(target, "public"), { recursive: true });

// Avoid silently using research-only providers in Basyrix's hosted product.
// Assertions make an upstream upgrade fail for review rather than skip a patch.
const aircraft = join(target, "server/providers/aircraft/opensky.js");
const aircraftMarker = "res.setHeader('X-Feed-Source', 'OpenSky Network');";
const aircraftGuard = `if (process.env.OPENSKY_LICENSED !== 'true') {
          if (await serveAdsbLolPointFallback(req, res, 'anon', 'basyrix_regional_provider')) return;
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Regional aircraft source is unavailable' }));
          return;
        }
        `;
let aircraftText = readFileSync(aircraft, "utf8");
if (!aircraftText.includes(aircraftMarker)) throw new Error("Upstream flight middleware changed; review the integration");
if (!aircraftText.includes("basyrix_regional_provider")) writeFileSync(aircraft, aircraftText.replace(aircraftMarker, aircraftGuard + aircraftMarker));
const news = join(target, "server/providers/regional/news.js");
const newsMarker = "const xml = await fetchRegionalText(";
let newsText = readFileSync(news, "utf8");
if (!newsText.includes(newsMarker)) throw new Error("Upstream news middleware changed; review the integration");
if (!newsText.includes("Basyrix uses GDELT")) writeFileSync(news, newsText.replace(newsMarker, "throw new Error('Basyrix uses GDELT');\n    " + newsMarker));

rmSync(join(target, "public/events/bhote-koshi-2026"), { recursive: true, force: true });

