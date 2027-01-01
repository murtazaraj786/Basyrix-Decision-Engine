/** Talks to a session's container. Results are untrusted: callers check paths and content before using them. */
import { ApiError, type Env } from "./env";
import { MAX_FILE } from "./guard";
import { ensureSchema, idleSessionIds, type Draft } from "./store";

export const RUN_SECONDS = 180;
export interface RunResult {
  code: number;
  timed_out: boolean;
  output: string;
  files: Array<{ path: string; content: string | null }>;
  skipped: string[];
}

async function call(env: Env, id: string, path: string, init?: RequestInit): Promise<unknown> {
  let last: unknown;
  // A cold container can refuse the first connection. A stream cannot be sent twice, so it is not retried.
  const tries = init?.body && typeof init.body !== "string" ? 1 : 3;
  for (let i = 0; i < tries; i++) {
    try {
      const res = await env.SANDBOX!.getByName(id).fetch(new Request("http://sandbox" + path, init));
      const data = (await res.json().catch(() => null)) as { error?: string } | null;
      if (res.ok && data) return data;
      last = data?.error ?? `status ${res.status}`;
      if (res.status !== 503 && res.status !== 502) break;
    } catch (e) {
      last = e instanceof Error ? e.message : e;
    }
    await new Promise((r) => setTimeout(r, 1000 * (i + 1)));
  }
  console.error("code-api sandbox", String(last).slice(0, 300));
  throw new ApiError("The session's container did not respond. Try again in a moment.", 503);
}

/** `archive` is only fetched when the container does not already hold this commit. */
export async function runInSandbox(env: Env, session: { id: string; head_sha: string; tenant_id: string; repo: string }, drafts: Draft[], command: string, archive: () => Promise<ReadableStream>): Promise<RunResult> {
  // Before the container starts, so its first command already has GitHub.
  await env.SANDBOX!.getByName(session.id).useGithub?.({ tenant: session.tenant_id });
  const state = (await call(env, session.id, "/state")) as { loaded: string | null };
  if (state.loaded !== session.head_sha) {
    await call(env, session.id, `/load?sha=${session.head_sha}`, { method: "POST", body: await archive(), duplex: "half" } as RequestInit);
  }
  const r = (await call(env, session.id, "/run", { method: "POST", body: JSON.stringify({ command, repo: session.repo, seconds: RUN_SECONDS, files: drafts.map(({ path, content }) => ({ path, content })) }) })) as Partial<RunResult>;
  return {
    code: Number(r.code ?? 1),
    timed_out: r.timed_out === true,
    output: String(r.output ?? "").slice(0, 32_000),
    files: (Array.isArray(r.files) ? r.files : []).slice(0, 200).filter((f) => f && typeof f.path === "string" && (f.content === null || (typeof f.content === "string" && f.content.length <= MAX_FILE))),
    skipped: (Array.isArray(r.skipped) ? r.skipped : []).slice(0, 50).map(String),
  };
}

export async function destroySandbox(env: Env, id: string): Promise<void> {
  await env.SANDBOX?.getByName(id).destroy().catch(() => {});
}

/** Sessions untouched for this long have their container deallocated. The next command starts a fresh one and
 * reloads the draft from D1, exactly as after a 10 minute sleep, so nothing is lost. */
export const IDLE_CLEANUP_HOURS = 24;
/** The sweep runs hourly and looks at the two hours after the cut-off, so a skipped run still catches every session. */
const SWEEP_WINDOW_HOURS = 2;
const SWEEP_LIMIT = 200;

export async function reapIdleSandboxes(env: Env, nowMs: number = Date.now()): Promise<number> {
  if (!env.SANDBOX) return 0;
  const hour = 3_600_000;
  const newest = new Date(nowMs - IDLE_CLEANUP_HOURS * hour).toISOString();
  const oldest = new Date(nowMs - (IDLE_CLEANUP_HOURS + SWEEP_WINDOW_HOURS) * hour).toISOString();
  await ensureSchema(env.CODE_DB);
  // A session someone is writing to right now (lock taken in the last 15 minutes) is left alone.
  const ids = await idleSessionIds(env.CODE_DB, oldest, newest, nowMs - 15 * 60_000, SWEEP_LIMIT);
  let done = 0;
  for (const id of ids) {
    try {
      await env.SANDBOX.getByName(id).destroy();
      done++;
    } catch (e) {
      console.error("code-api idle cleanup", id, String(e instanceof Error ? e.message : e).slice(0, 200));
    }
  }
  if (ids.length) console.log(`code-api idle cleanup: ${done} of ${ids.length} containers deallocated`);
  return done;
}
