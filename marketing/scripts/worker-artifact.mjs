import { readFile, readdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { Miniflare } from "miniflare";

// Validate the built Worker in workerd, where cloudflare: imports are available.
// Importing the bundle into Node no longer reflects its deployment runtime.
export async function loadWorkerArtifact() {
  const root = resolve(import.meta.dirname, "..");
  JSON.parse(await readFile(resolve(root, "dist/.openai/hosting.json"), "utf8"));
  const scriptPath = resolve(root, "dist/server/index.js");
  await readFile(scriptPath, "utf8");
  const moduleRoot = dirname(scriptPath);
  const files = await readdir(moduleRoot, { recursive: true });
  const modules = [{ type: "ESModule", path: scriptPath }, ...files.filter(file => file !== "index.js" && /\.(?:m?js|wasm)$/.test(file)).map(file => ({
    type: file.endsWith(".wasm") ? "CompiledWasm" : "ESModule",
    path: resolve(moduleRoot, file),
  }))];
  const worker = new Miniflare({
    modules,
    modulesRoot: moduleRoot,
    compatibilityDate: "2026-07-30",
    compatibilityFlags: ["nodejs_compat"],
    cf: false,
    serviceBindings: { ASSETS: async () => new Response("Not found", { status: 404 }) },
  });
  try { await worker.ready; return worker; }
  catch (error) { await worker.dispose(); throw error; }
}

if (process.argv.includes("--validate")) {
  const worker = await loadWorkerArtifact();
  try {
    const response = await worker.dispatchFetch("http://localhost/", { headers: { accept: "text/html" } });
    if (response.status !== 200 || !response.headers.get("content-type")?.startsWith("text/html")) {
      throw new Error(`Built Worker did not render HTML: ${response.status}`);
    }
    await response.text();
  } finally { await worker.dispose(); }
}
