/**
 * GitHub over a per-tenant GitHub App.
 *
 * Each workspace registers its own private App through GitHub's manifest flow, so there is no
 * shared Basyrix credential and no installation id a caller could swap for someone else's. Every
 * token is minted for one repository with only the permissions the operation needs, lives in memory
 * for the length of the request and is never stored or returned.
 */
import { ApiError } from "./env";

const API = "https://api.github.com";
const b64url = (bytes: Uint8Array) => btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const enc = new TextEncoder();

/** GitHub issues PKCS#1 keys ("BEGIN RSA PRIVATE KEY"); WebCrypto only imports PKCS#8, so wrap it. */
export function pemToPkcs8(pem: string): Uint8Array {
  const body = pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
  if (!pem.includes("BEGIN RSA PRIVATE KEY")) return der;
  const len = (n: number) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]);
  const head = [0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
  const inner = [...head, 0x04, ...len(der.length), ...der];
  return new Uint8Array([0x30, ...len(inner.length), ...inner]);
}

/** RS256 is what GitHub accepts for App authentication; there is no post-quantum option there. */
export async function appJwt(appId: number, pem: string, now = Date.now()): Promise<string> {
  const key = await crypto.subtle.importKey("pkcs8", pemToPkcs8(pem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const t = Math.floor(now / 1000);
  const part = (v: unknown) => b64url(enc.encode(JSON.stringify(v)));
  const input = `${part({ alg: "RS256", typ: "JWT" })}.${part({ iat: t - 60, exp: t + 540, iss: String(appId) })}`;
  return `${input}.${b64url(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(input))))}`;
}

export type Mode = "read" | "write";
type Permissions = Record<string, "read" | "write">;

/** What the App asks for at registration. `read` is enough to scan; `write` can also propose changes. */
export const MODE_PERMISSIONS: Record<Mode, Permissions> = {
  read: { metadata: "read", contents: "read" },
  write: { metadata: "read", contents: "write", pull_requests: "write", workflows: "write", checks: "read", actions: "write" },
};

export interface TreeFile {
  path: string;
  sha: string;
  size: number;
  mode: string;
}
export interface Repo {
  full_name: string;
  private: boolean;
  default_branch: string;
  description: string | null;
  pushed_at: string | null;
}
export interface PullState {
  number: number;
  url: string;
  state: string;
  merged: boolean;
  draft: boolean;
}

export const REPO = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
const encPath = (p: string) => p.split("/").map(encodeURIComponent).join("/");

/** GitHub often says only "Validation Failed" in `message` and puts the real reason in `errors`. */
function reasonOf(data: { message?: string; errors?: unknown } | null): string {
  const list = Array.isArray(data?.errors) ? data.errors : [];
  const details = list.map((e) => (typeof e === "string" ? e : String((e as { message?: string } | null)?.message ?? ""))).filter(Boolean);
  const said = [String(data?.message ?? ""), ...details].filter((t, i) => t && !(i === 0 && details.length && /^validation failed$/i.test(t)));
  return [...new Set(said)].join(". ").slice(0, 300);
}

export async function gh<T>(token: string, method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(API + path, {
    method,
    // Workers have no redirect: "error" (it throws). With "manual" a redirect is simply not ok below.
    redirect: "manual",
    headers: {
      accept: "application/vnd.github+json",
      "user-agent": "basyrix-code",
      "x-github-api-version": "2022-11-28",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body === undefined ? {} : { "content-type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const data = (await res.json().catch(() => null)) as (T & { message?: string; errors?: unknown }) | null;
  if (!res.ok) throw new GitHubError(res.status, reasonOf(data));
  return data as T;
}

export class GitHubError extends ApiError {
  constructor(readonly code: number, readonly reason: string) {
    super(
      code === 401 ? "GitHub no longer accepts this connection. Connect GitHub again."
      : code === 404 ? "GitHub could not find that, or the connection does not have access to it."
      : code === 403 || code === 429 ? "GitHub refused the request: missing permission or rate limit. " + reason
      : `GitHub returned ${code}. ${reason}`,
      code === 404 ? 404 : code === 409 || code === 422 ? 409 : 502
    );
  }
}

export interface AppCredential {
  app_id: number;
  pem: string;
  installation_id: number;
}

export async function mintToken(app: AppCredential, permissions?: Permissions, repo?: string): Promise<string> {
  const jwt = await appJwt(app.app_id, app.pem);
  const r = await gh<{ token: string }>(jwt, "POST", `/app/installations/${app.installation_id}/access_tokens`, {
    // Without a list the token gets everything the installation allows (the builder shell, src/egress.ts).
    ...(permissions ? { permissions } : {}),
    ...(repo ? { repositories: [repo.split("/")[1]] } : {}),
  });
  return r.token;
}

export async function listRepos(token: string): Promise<Repo[]> {
  const out: Repo[] = [];
  for (let page = 1; page <= 5; page++) {
    const r = await gh<{ total_count: number; repositories: Repo[] }>(token, "GET", `/installation/repositories?per_page=100&page=${page}`);
    out.push(...r.repositories.map((x) => ({ full_name: x.full_name, private: x.private, default_branch: x.default_branch, description: x.description, pushed_at: x.pushed_at })));
    if (out.length >= r.total_count || !r.repositories.length) break;
  }
  return out.sort((a, b) => String(b.pushed_at).localeCompare(String(a.pushed_at)));
}

export const getRepo = (token: string, repo: string) => gh<Repo>(token, "GET", `/repos/${repo}`);

export async function branchHead(token: string, repo: string, branch: string): Promise<{ sha: string; protected: boolean }> {
  const r = await gh<{ commit: { sha: string }; protected: boolean }>(token, "GET", `/repos/${repo}/branches/${encodeURIComponent(branch)}`);
  return { sha: r.commit.sha, protected: r.protected };
}

export async function listBranches(token: string, repo: string): Promise<Array<{ name: string; protected: boolean }>> {
  const out: Array<{ name: string; protected: boolean }> = [];
  for (let page = 1; page <= 5; page++) {
    const r = await gh<Array<{ name: string; protected: boolean }>>(token, "GET", `/repos/${repo}/branches?per_page=100&page=${page}`);
    out.push(...r.map((b) => ({ name: b.name, protected: b.protected })));
    if (r.length < 100) break;
  }
  return out;
}

/** Regular files only: a symlink or submodule entry must never be followed or rewritten. */
export async function getTree(token: string, repo: string, sha: string): Promise<{ files: TreeFile[]; truncated: boolean }> {
  const r = await gh<{ truncated: boolean; tree: Array<{ path: string; mode: string; type: string; sha: string; size?: number }> }>(token, "GET", `/repos/${repo}/git/trees/${sha}?recursive=1`);
  return {
    truncated: r.truncated,
    files: r.tree.filter((t) => t.type === "blob" && (t.mode === "100644" || t.mode === "100755")).map((t) => ({ path: t.path, sha: t.sha, size: t.size ?? 0, mode: t.mode })),
  };
}

/** Null when the file is binary. */
export async function getText(token: string, repo: string, blobSha: string): Promise<string | null> {
  const r = await gh<{ content: string }>(token, "GET", `/repos/${repo}/git/blobs/${blobSha}`);
  const bytes = Uint8Array.from(atob(r.content.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  if (bytes.includes(0)) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** Full commit SHA for a tag or branch of any public action repository, or null if it won't resolve. */
export async function resolveRef(token: string, repo: string, ref: string): Promise<string | null> {
  try {
    const r = await gh<{ sha: string }>(token, "GET", `/repos/${repo}/commits/${encPath(ref)}`);
    return /^[0-9a-f]{40}$/.test(r.sha) ? r.sha : null;
  } catch {
    return null;
  }
}

/** The repository at one commit as a gzipped tar. GitHub answers with a short-lived link to its own
 * download host, which is followed without the token. */
export async function archive(token: string, repo: string, sha: string): Promise<ReadableStream> {
  const res = await fetch(`${API}/repos/${repo}/tarball/${sha}`, { redirect: "manual", headers: { authorization: `Bearer ${token}`, "user-agent": "basyrix-code", accept: "application/vnd.github+json" } });
  const to = res.headers.get("location");
  if (res.status !== 302 || !to || new URL(to).protocol !== "https:" || new URL(to).hostname !== "codeload.github.com") throw new GitHubError(res.status, "The repository could not be downloaded.");
  const file = await fetch(to, { redirect: "manual", headers: { "user-agent": "basyrix-code" } });
  if (!file.ok || !file.body) throw new GitHubError(file.status, "The repository could not be downloaded.");
  return file.body;
}

export interface Change {
  path: string;
  mode: string;
  /** null deletes the file. */
  content: string | null;
}

/** One commit on top of `parent`. Creates the branch on first use, otherwise fast-forwards it (never forced). */
export async function commit(token: string, repo: string, input: { parent: string; branch: string; create: boolean; message: string; changes: Change[] }): Promise<string> {
  const base = await gh<{ tree: { sha: string } }>(token, "GET", `/repos/${repo}/git/commits/${input.parent}`);
  const tree = await gh<{ sha: string }>(token, "POST", `/repos/${repo}/git/trees`, {
    base_tree: base.tree.sha,
    tree: input.changes.map((c) => ({ path: c.path, mode: c.mode, type: "blob", ...(c.content === null ? { sha: null } : { content: c.content }) })),
  });
  const made = await gh<{ sha: string }>(token, "POST", `/repos/${repo}/git/commits`, { message: input.message, tree: tree.sha, parents: [input.parent] });
  if (input.create) await gh(token, "POST", `/repos/${repo}/git/refs`, { ref: `refs/heads/${input.branch}`, sha: made.sha });
  else await gh(token, "PATCH", `/repos/${repo}/git/refs/heads/${encPath(input.branch)}`, { sha: made.sha, force: false });
  return made.sha;
}

export async function openPull(token: string, repo: string, input: { title: string; body: string; head: string; base: string }): Promise<{ number: number; url: string }> {
  const send = (draft: boolean) => gh<{ number: number; html_url: string }>(token, "POST", `/repos/${repo}/pulls`, { ...input, draft });
  let r;
  try {
    r = await send(true);
  } catch (e) {
    // Draft pull requests are not available on every GitHub plan.
    if (!(e instanceof GitHubError) || e.code !== 422 || !/draft/i.test(e.reason)) throw e;
    r = await send(false);
  }
  return { number: r.number, url: r.html_url };
}

/** The open pull request for a branch, if someone already made one. */
export async function findPull(token: string, repo: string, branch: string): Promise<{ number: number; url: string } | null> {
  const r = await gh<Array<{ number: number; html_url: string }>>(token, "GET", `/repos/${repo}/pulls?state=open&head=${encodeURIComponent(`${repo.split("/")[0]}:${branch}`)}&per_page=1`);
  return r[0] ? { number: r[0].number, url: r[0].html_url } : null;
}

export interface Run {
  id: number;
  name: string;
  title: string;
  event: string;
  status: string;
  conclusion: string | null;
  branch: string;
  sha: string;
  url: string;
  created_at: string;
}
type RawRun = { id: number; name: string; display_title: string; event: string; status: string; conclusion: string | null; head_branch: string; head_sha: string; html_url: string; created_at: string };
const toRun = (r: RawRun): Run => ({ id: r.id, name: r.name, title: r.display_title, event: r.event, status: r.status, conclusion: r.conclusion, branch: r.head_branch, sha: r.head_sha, url: r.html_url, created_at: r.created_at });
export async function listRuns(token: string, repo: string, branch: string): Promise<Run[]> {
  return (await gh<{ workflow_runs: RawRun[] }>(token, "GET", `/repos/${repo}/actions/runs?branch=${encodeURIComponent(branch)}&per_page=20`)).workflow_runs.map(toRun);
}
export const getRun = async (token: string, repo: string, id: number) => toRun(await gh<RawRun>(token, "GET", `/repos/${repo}/actions/runs/${id}`));
export const dispatch = (token: string, repo: string, file: string, ref: string, inputs: Record<string, string>) => gh(token, "POST", `/repos/${repo}/actions/workflows/${encodeURIComponent(file)}/dispatches`, { ref, inputs });
export const runAction = (token: string, repo: string, id: number, action: "rerun" | "rerun-failed-jobs" | "cancel") => gh(token, "POST", `/repos/${repo}/actions/runs/${id}/${action}`);

export interface Job {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  steps: Array<{ name: string; conclusion: string | null }>;
}
export const listJobs = async (token: string, repo: string, run: number) => (await gh<{ jobs: Job[] }>(token, "GET", `/repos/${repo}/actions/runs/${run}/jobs?filter=latest&per_page=100`)).jobs;

/** Where GitHub keeps logs and archives. Its links there are signed, so they are followed without a token. */
export function isDownload(link: string): boolean {
  try {
    const u = new URL(link);
    return u.protocol === "https:" && (u.hostname === "codeload.github.com" || /^[a-z0-9]+\.blob\.core\.windows\.net$/.test(u.hostname) || /^[a-z0-9.-]+\.actions\.githubusercontent\.com$/.test(u.hostname));
  } catch {
    return false;
  }
}
/** The last part of a job's log. Null when GitHub has none, as for a job that never started. */
export async function jobLog(token: string, repo: string, job: number, max = 2_000_000): Promise<string | null> {
  const res = await fetch(`${API}/repos/${repo}/actions/jobs/${job}/logs`, { redirect: "manual", headers: { authorization: `Bearer ${token}`, "user-agent": "basyrix-code", accept: "application/vnd.github+json" } });
  const to = res.headers.get("location");
  if (res.status !== 302 || !to || !isDownload(to)) return null;
  const file = await fetch(to, { redirect: "manual", headers: { "user-agent": "basyrix-code" } });
  if (!file.ok || !file.body) return null;
  const reader = file.body.pipeThrough(new TextDecoderStream()).getReader();
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text.slice(-max);
    text += value;
    if (text.length > max * 2) text = text.slice(-max);
  }
}

/** What the App itself may do, and where its owner changes that. */
export async function appSettings(app: AppCredential): Promise<{ actions: boolean; url: string }> {
  const r = await gh<{ slug: string; owner: { login: string; type?: string }; permissions: Record<string, string> }>(await appJwt(app.app_id, app.pem), "GET", "/app");
  return { actions: r.permissions?.actions === "write", url: `https://github.com/${r.owner.type === "Organization" ? `organizations/${r.owner.login}/` : ""}settings/apps/${r.slug}/permissions` };
}

export async function pullState(token: string, repo: string, number: number): Promise<PullState> {
  const r = await gh<{ number: number; html_url: string; state: string; merged: boolean; draft: boolean }>(token, "GET", `/repos/${repo}/pulls/${number}`);
  return { number: r.number, url: r.html_url, state: r.state, merged: r.merged, draft: r.draft };
}

export async function checks(token: string, repo: string, sha: string): Promise<Array<{ name: string; status: string; conclusion: string | null; url: string }>> {
  const r = await gh<{ check_runs: Array<{ name: string; status: string; conclusion: string | null; html_url: string }> }>(token, "GET", `/repos/${repo}/commits/${sha}/check-runs?per_page=100`);
  return r.check_runs.map((c) => ({ name: c.name, status: c.status, conclusion: c.conclusion, url: c.html_url }));
}
