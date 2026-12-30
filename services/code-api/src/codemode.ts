/**
 * Cloudflare Code Mode: runs a script the model wrote in a fresh, throwaway Worker.
 *
 * The script has no network, no bindings and no secrets. All it can reach are the functions passed in here, and
 * those run in this Worker behind the same checks as the builder's other tools (src/agent.ts).
 * Loaded on demand from index.ts, because the package only loads in the Workers runtime.
 */
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import type { CodeResult, CodeTools } from "./agent";

const TIMEOUT_MS = 60_000;
const CPU_MS = 10_000;

export async function runCode(loader: WorkerLoader, code: string, tools: CodeTools): Promise<CodeResult> {
  const executor = new DynamicWorkerExecutor({ loader, timeout: TIMEOUT_MS, globalOutbound: null, limits: { cpuMs: CPU_MS } });
  try {
    const r = await executor.execute(code, Object.entries(tools).map(([name, fns]) => ({ name, fns })));
    return { result: r.result, error: r.error, logs: r.logs ?? [] };
  } catch (e) {
    // The platform throws, rather than answers, when a script does not parse or uses up its CPU time.
    return { result: undefined, error: e instanceof Error ? e.message : "the script could not run", logs: [] };
  }
}
