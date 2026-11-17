// Starts and stops one `wrangler dev` process on a local port, against a shared --persist-to
// directory. One server at a time: two workerd processes must never open the same D1 file.
import { spawn, spawnSync } from "node:child_process";
import { createWriteStream } from "node:fs";
import { createServer } from "node:net";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";

const require = createRequire(import.meta.url);
const wranglerBin = join(dirname(require.resolve("wrangler/package.json")), "bin", "wrangler.js");

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function waitForHealth(base, child, logPath, timeoutMs, healthPath) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`wrangler dev exited early (code ${child.exitCode}); see ${logPath}`);
    try {
      const res = await fetch(`${base}${healthPath}`, { signal: AbortSignal.timeout(2000) });
      await res.arrayBuffer();
      if (res.status === 200) return;
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`wrangler dev did not answer ${healthPath} within ${timeoutMs} ms; see ${logPath}`);
}

export async function startServer({ configPath, persistDir, logPath, cwd, healthPath = "/health", additionalConfigs = [] }) {
  const port = await freePort();
  const inspectorPort = await freePort();
  const log = createWriteStream(logPath, { flags: "a" });
  const child = spawn(
    process.execPath,
    [
      wranglerBin, "dev",
      "--config", configPath,
      ...additionalConfigs.flatMap((config) => ["--config", config]),
      "--ip", "127.0.0.1",
      "--port", String(port),
      "--inspector-port", String(inspectorPort),
      "--persist-to", persistDir,
      "--show-interactive-dev-session=false",
    ],
    {
      cwd,
      env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "true", FORCE_COLOR: "0", NO_COLOR: "1" },
      stdio: ["ignore", "pipe", "pipe"],
      detached: process.platform !== "win32",
    }
  );
  child.stdout.pipe(log);
  child.stderr.pipe(log);
  const base = `http://127.0.0.1:${port}`;
  try {
    await waitForHealth(base, child, logPath, 120_000, healthPath);
  } catch (error) {
    await stopChild(child);
    throw error;
  }
  return { base, port, stop: () => stopChild(child) };
}

async function stopChild(child) {
  if (child.exitCode !== null) return;
  const exited = new Promise((resolve) => child.once("exit", resolve));
  if (process.platform === "win32") {
    // wrangler starts workerd as a grandchild; only a tree kill releases the D1 files.
    spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
  } else {
    try { process.kill(-child.pid, "SIGTERM"); } catch { child.kill("SIGTERM"); }
  }
  await Promise.race([exited, new Promise((r) => setTimeout(r, 10_000))]);
  // Give the OS a moment to release SQLite file handles before the next process opens them.
  await new Promise((r) => setTimeout(r, 300));
}
