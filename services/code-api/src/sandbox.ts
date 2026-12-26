/** Talks to a session's container. Results are untrusted: callers check paths and content before using them. */
import { ApiError, type Env } from "./env";
import { MAX_FILE } from "./guard";
import type { Draft } from "./store";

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
