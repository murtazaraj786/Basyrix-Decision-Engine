// The harness seeds identities with the production TypeScript auth code (services/shared/auth),
// never a reimplementation: a session or API key it creates is exactly what auth-api would issue.
// The sources use extensionless imports, so they are bundled once into the work directory.
import { build } from "esbuild";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export async function loadSharedAuth(repoRoot, workDir) {
  const outfile = join(workDir, "shared-auth.mjs");
  await build({
    entryPoints: [join(repoRoot, "services", "shared", "auth", "index.ts")],
    outfile,
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    logLevel: "silent",
  });
  return import(pathToFileURL(outfile).href);
}
