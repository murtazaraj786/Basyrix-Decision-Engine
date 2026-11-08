// Atlas site build: no framework. Reads the generated static API (public/api) and the engine
// content, renders every page to HTML, bundles the browser scripts with esbuild, and assembles
// one stylesheet from design/tokens.css + design/icons.css + the shared app menu + site/css/atlas.css.
//   node --experimental-strip-types site/build.ts      (run after build:api)
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { build } from "esbuild";
import { ApiData } from "./data.ts";
import { loadMenu, renderPage, type PageOpts } from "./shell.ts";
import { indexPage } from "./pages/index.ts";
import { docsPage } from "./pages/docs.ts";
import { matrixPage } from "./pages/matrix.ts";
import { techniquePage } from "./pages/technique.ts";
import { detectionsPage } from "./pages/detections.ts";
import { loadCatalogue, loadMapping, loadSpecs } from "../engine/load.ts";
import type { EngineData } from "../engine/generate.ts";
import type { PackLite } from "../engine/backends.ts";

const ROOT = process.cwd();            // soc-response-atlas
const REPO = join(ROOT, "..");
const DIST = join(ROOT, "dist");
const t0 = Date.now();

await rm(DIST, { recursive: true, force: true });
await mkdir(join(DIST, "assets"), { recursive: true });
await cp(join(ROOT, "public"), DIST, { recursive: true });

// Stylesheet and shared menu script
const menu = loadMenu(REPO);
const css = [
  await readFile(join(REPO, "design/tokens.css"), "utf8"),
  await readFile(join(REPO, "design/icons.css"), "utf8"),
  menu.style,
  await readFile(join(ROOT, "site/css/atlas.css"), "utf8"),
].join("\n");
await writeFile(join(DIST, "assets/atlas.css"), css);
await writeFile(join(DIST, "assets/appmenu.js"), menu.script);

// Browser scripts
await build({
  entryPoints: ["matrix", "technique", "detections"].map((n) => join(ROOT, `site/client/${n}.ts`)),
  outdir: join(DIST, "assets"), bundle: true, minify: true, format: "iife", target: "es2022", legalComments: "none", logLevel: "warning",
});

// Data
const api = new ApiData(ROOT);
const [matrix, search, ids, catalogue, mapping, specs] = await Promise.all([api.matrix(), api.searchIndex(), api.techniqueIds(), loadCatalogue(), loadMapping("sentinel"), loadSpecs()]);
const packs: Record<string, PackLite> = {};
let sentinel = 0, elastic = 0, neither = 0;
for (const id of ids) {
  const p = await api.pack(id);
  packs[id] = { technique_id: p.technique_id, name: p.name, tactics: p.tactics, false_positive_considerations: p.false_positive_considerations.slice(0, 3) };
  const s = p.queries.kql.some((q) => q.description.includes("(Source:")), e = p.queries.esql.some((q) => q.description.includes("(Source:"));
  sentinel += +s; elastic += +e; neither += +(!s && !e);
}
const authored: EngineData["authored"] = {};
for (const s of specs) (authored[s.technique_id] ??= []).push({ id: s.id, title: s.title });
const engine = { catalogue, mapping, packs, authored, techniques: search.map((t) => ({ technique_id: t.technique_id, name: t.name, tactics: t.tactics })) };

// Pages
const out = async (path: string, opts: PageOpts) => {
  const dir = join(DIST, path);
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, "index.html"), renderPage(opts, menu));
};
await out(".", indexPage());
await out("docs", docsPage({ sentinel, elastic, neither, total: ids.length }));
await out("attack", matrixPage(matrix));
await out("detections", detectionsPage(JSON.stringify(engine)));
for (const id of ids) await out(join("attack", id), techniquePage(await api.pack(id), await api.confluence(id)));

console.log(`site: ${ids.length + 4} pages, ${(css.length / 1024).toFixed(0)} KB css, built in ${Date.now() - t0} ms`);
