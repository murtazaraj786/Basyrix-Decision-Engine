/**
 * D1 persistence. Every row carries tenant_id and every query filters on it, including for the
 * platform admin role: a customer's repositories are only ever visible inside their own workspace.
 */
import { forgetStatements, link, type GraphEdge } from "../../shared/graph";
import { GRAPH_SCHEMA } from "../../shared/graph";
import { migrateOnce, schemaFingerprint } from "../../shared/migrate";
import { ApiError } from "./env";
import type { Mode } from "./github";
import type { ScanResult } from "./pipeline";

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS cd_github (tenant_id TEXT PRIMARY KEY, app_id INTEGER NOT NULL, slug TEXT NOT NULL, app_url TEXT NOT NULL, owner TEXT NOT NULL,
    installation_id INTEGER, envelope TEXT NOT NULL, mode TEXT NOT NULL, connected_by TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS cd_states (hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subject TEXT NOT NULL, mode TEXT NOT NULL, expires_ms INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS cd_scans (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, repo TEXT NOT NULL, branch TEXT NOT NULL, sha TEXT NOT NULL, status TEXT NOT NULL,
    score INTEGER NOT NULL, result TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS cd_scans_repo ON cd_scans (tenant_id, repo, created_at)`,
  `CREATE TABLE IF NOT EXISTS cd_sessions (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, repo TEXT NOT NULL, base_branch TEXT NOT NULL,
    head_sha TEXT NOT NULL, root TEXT, model TEXT, branch TEXT, pr_number INTEGER, pr_url TEXT, revision INTEGER NOT NULL DEFAULT 1, lock_token TEXT, lock_ms INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS cd_sessions_recent ON cd_sessions (tenant_id, updated_at)`,
  `CREATE TABLE IF NOT EXISTS cd_runs (seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, session_id TEXT NOT NULL, tenant_id TEXT NOT NULL, actor TEXT NOT NULL, command TEXT NOT NULL, result TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS cd_runs_session ON cd_runs (session_id, seq)`,
  ...GRAPH_SCHEMA,
  `CREATE TABLE IF NOT EXISTS cd_files (session_id TEXT NOT NULL, path TEXT NOT NULL, content TEXT, original TEXT, mode TEXT NOT NULL, PRIMARY KEY (session_id, path))`,
  `CREATE TABLE IF NOT EXISTS cd_messages (seq INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, steps TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS cd_messages_session ON cd_messages (session_id, seq)`,
  `CREATE TABLE IF NOT EXISTS cd_audit (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, at TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS cd_audit_recent ON cd_audit (tenant_id, at)`,
];
const VERSION = schemaFingerprint(SCHEMA);
const ready = new WeakSet<D1Database>();
export async function ensureSchema(db: D1Database): Promise<void> {
  if (ready.has(db)) return;
  await migrateOnce(db, "code", VERSION, async () => {
    for (const s of SCHEMA) await db.prepare(s).run();
  });
  ready.add(db);
}
const now = () => new Date().toISOString();

export async function audit(db: D1Database, tenant: string, actor: string, event: string, target: string, detail: unknown = {}): Promise<void> {
  await db.prepare("INSERT INTO cd_audit (id, tenant_id, at, actor, event, target, detail) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(crypto.randomUUID(), tenant, now(), actor, event, target, JSON.stringify(detail)).run();
}
export async function listAudit(db: D1Database, tenant: string) {
  const r = await db.prepare("SELECT at, actor, event, target, detail FROM cd_audit WHERE tenant_id = ? ORDER BY at DESC LIMIT 100").bind(tenant).all<{ at: string; actor: string; event: string; target: string; detail: string }>();
  return r.results.map((x) => ({ ...x, detail: JSON.parse(x.detail) }));
}

// ---------------------------------------------------------------- GitHub connection

export interface Connection {
  tenant_id: string;
  app_id: number;
  slug: string;
  app_url: string;
  owner: string;
  installation_id: number | null;
  envelope: string;
  mode: Mode;
  connected_by: string;
  created_at: string;
}
export const getConnection = (db: D1Database, tenant: string) => db.prepare("SELECT * FROM cd_github WHERE tenant_id = ?").bind(tenant).first<Connection>();
export async function saveConnection(db: D1Database, c: Omit<Connection, "created_at" | "installation_id">): Promise<void> {
  await db
    .prepare(`INSERT INTO cd_github (tenant_id, app_id, slug, app_url, owner, installation_id, envelope, mode, connected_by, created_at) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)
      ON CONFLICT (tenant_id) DO UPDATE SET app_id = excluded.app_id, slug = excluded.slug, app_url = excluded.app_url, owner = excluded.owner, installation_id = NULL,
      envelope = excluded.envelope, mode = excluded.mode, connected_by = excluded.connected_by, created_at = excluded.created_at`)
    .bind(c.tenant_id, c.app_id, c.slug, c.app_url, c.owner, c.envelope, c.mode, c.connected_by, now())
    .run();
}
export const setInstallation = (db: D1Database, tenant: string, id: number | null) => db.prepare("UPDATE cd_github SET installation_id = ? WHERE tenant_id = ?").bind(id, tenant).run();
export const deleteConnection = (db: D1Database, tenant: string) => db.prepare("DELETE FROM cd_github WHERE tenant_id = ?").bind(tenant).run();

async function digest(value: string): Promise<string> {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))), (b) => b.toString(16).padStart(2, "0")).join("");
}
/** One-time value tying the browser that started a connection to the one GitHub sends back. */
export async function createState(db: D1Database, tenant: string, subject: string, mode: Mode): Promise<string> {
  const state = crypto.randomUUID() + crypto.randomUUID();
  await db.prepare("DELETE FROM cd_states WHERE expires_ms < ?").bind(Date.now()).run();
  await db.prepare("INSERT INTO cd_states (hash, tenant_id, subject, mode, expires_ms) VALUES (?, ?, ?, ?, ?)").bind(await digest(state), tenant, subject, mode, Date.now() + 30 * 60_000).run();
  return state;
}
export async function takeState(db: D1Database, state: string, tenant: string, subject: string): Promise<Mode | null> {
  const row = await db.prepare("DELETE FROM cd_states WHERE hash = ? AND tenant_id = ? AND subject = ? AND expires_ms > ? RETURNING mode").bind(await digest(state), tenant, subject, Date.now()).first<{ mode: Mode }>();
  return row?.mode ?? null;
}

// ---------------------------------------------------------------- scans

export interface Scan extends ScanResult {
  id: string;
  repo: string;
  branch: string;
  sha: string;
  notes: string[];
  /** Missing on scans from before other branches could be scanned: those were all of the default branch. */
  is_default?: boolean;
  /** Whether a fix may be committed to the branch itself. A hint for the page: it is checked again when used. */
  direct_ok?: boolean;
  created_at: string;
}
export async function saveScan(db: D1Database, tenant: string, actor: string, repo: string, branch: string, sha: string, result: ScanResult & { notes: string[]; is_default: boolean; direct_ok: boolean }): Promise<Scan> {
  const id = crypto.randomUUID();
  const at = now();
  await db.prepare("INSERT INTO cd_scans (id, tenant_id, repo, branch, sha, status, score, result, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(id, tenant, repo, branch, sha, result.status, result.score, JSON.stringify(result), actor, at).run();
  // Keep the last 30 per branch: enough for a trend, bounded for the database.
  await db.prepare("DELETE FROM cd_scans WHERE tenant_id = ? AND repo = ? AND branch = ? AND id NOT IN (SELECT id FROM cd_scans WHERE tenant_id = ? AND repo = ? AND branch = ? ORDER BY created_at DESC LIMIT 30)").bind(tenant, repo, branch, tenant, repo, branch).run();
  return { ...result, id, repo, branch, sha, created_at: at };
}
type ScanRow = { id: string; repo: string; branch: string; sha: string; result: string; created_at: string };
const toScan = (r: ScanRow): Scan => ({ ...(JSON.parse(r.result) as ScanResult & { notes: string[] }), id: r.id, repo: r.repo, branch: r.branch, sha: r.sha, created_at: r.created_at });
export async function getScan(db: D1Database, tenant: string, id: string): Promise<Scan | null> {
  const r = await db.prepare("SELECT * FROM cd_scans WHERE tenant_id = ? AND id = ?").bind(tenant, id).first<ScanRow>();
  return r ? toScan(r) : null;
}
/** The newest scan of each branch, without its findings. */
export async function latestScans(db: D1Database, tenant: string) {
  const r = await db.prepare("SELECT * FROM cd_scans s WHERE tenant_id = ? AND created_at = (SELECT MAX(created_at) FROM cd_scans WHERE tenant_id = s.tenant_id AND repo = s.repo AND branch = s.branch) ORDER BY created_at DESC LIMIT 500").bind(tenant).all<ScanRow>();
  return r.results.map(toScan).map(({ findings: _f, ...s }) => s);
}

// ---------------------------------------------------------------- sessions and drafts

export type Kind = "change" | "app" | "fix";
export interface Session {
  id: string;
  tenant_id: string;
  kind: Kind;
  title: string;
  repo: string;
  base_branch: string;
  /** Files are read at this commit; it moves forward each time a draft is committed. */
  head_sha: string;
  root: string | null;
  model: string | null;
  branch: string | null;
  pr_number: number | null;
  pr_url: string | null;
  revision: number;
  lock_token: string | null;
  lock_ms: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}
export interface Draft {
  path: string;
  /** null: the file is deleted. */
  content: string | null;
  /** null: the file is new. */
  original: string | null;
  mode: string;
}
export interface Step {
  kind: string;
  text: string;
  ok: boolean;
  /** End of a command's output, for the person reading along. */
  output?: string;
}

export async function createSession(db: D1Database, s: Pick<Session, "tenant_id" | "kind" | "title" | "repo" | "base_branch" | "head_sha" | "root" | "model" | "created_by"> & { branch?: string | null }): Promise<Session> {
  const id = crypto.randomUUID();
  const at = now();
  await db
    .prepare("INSERT INTO cd_sessions (id, tenant_id, kind, title, repo, base_branch, head_sha, root, model, branch, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(id, s.tenant_id, s.kind, s.title, s.repo, s.base_branch, s.head_sha, s.root, s.model, s.branch ?? null, s.created_by, at, at)
    .run();
  await link(db, s.tenant_id, id, [
    { from: { kind: "code_session", ref: id, props: { kind: s.kind, base_branch: s.base_branch, model: s.model } }, rel: "works_on", to: { kind: "repo", ref: s.repo, shared: true } },
    { from: { kind: "person", ref: s.created_by, shared: true }, rel: "started", to: { kind: "code_session", ref: id } },
  ]).catch((e) => console.error("code-api graph", String(e).slice(0, 200)));
  return (await getSession(db, s.tenant_id, id))!;
}
/** Sessions whose last change is between `newest` and `oldest` (ISO times) and that nobody holds the write lock on.
 * Only the container of such a session is cleaned up; the session and its drafts stay in D1. */
export async function idleSessionIds(db: D1Database, oldest: string, newest: string, lockedAfterMs: number, limit: number): Promise<string[]> {
  const r = await db
    .prepare("SELECT id FROM cd_sessions WHERE updated_at >= ? AND updated_at < ? AND lock_ms < ? ORDER BY updated_at LIMIT ?")
    .bind(oldest, newest, lockedAfterMs, limit)
    .all<{ id: string }>();
  return r.results.map((x) => x.id);
}
export const getSession = (db: D1Database, tenant: string, id: string) => db.prepare("SELECT * FROM cd_sessions WHERE tenant_id = ? AND id = ?").bind(tenant, id).first<Session>();
export async function listSessions(db: D1Database, tenant: string, fixesOnly: boolean): Promise<Session[]> {
  const r = await db.prepare(`SELECT * FROM cd_sessions WHERE tenant_id = ? ${fixesOnly ? "AND kind = 'fix'" : ""} ORDER BY updated_at DESC LIMIT 50`).bind(tenant).all<Session>();
  return r.results;
}
export async function deleteSession(db: D1Database, tenant: string, id: string): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM cd_files WHERE session_id IN (SELECT id FROM cd_sessions WHERE tenant_id = ? AND id = ?)").bind(tenant, id),
    db.prepare("DELETE FROM cd_messages WHERE session_id IN (SELECT id FROM cd_sessions WHERE tenant_id = ? AND id = ?)").bind(tenant, id),
    db.prepare("DELETE FROM cd_runs WHERE tenant_id = ? AND session_id = ?").bind(tenant, id),
    ...forgetStatements(db, tenant, id),
    db.prepare("DELETE FROM cd_sessions WHERE tenant_id = ? AND id = ?").bind(tenant, id),
  ]);
}

// ---------------------------------------------------------------- command runs

/** What is kept of one command the builder ran in a session's container. Secrets are removed before it is stored. */
export interface RunRecord {
  code: number | null;
  timed_out: boolean;
  output: string;
  files: Array<{ path: string; deleted: boolean; bytes: number }>;
  skipped: string[];
  seconds: number;
  /** Set when the container never answered, so there is no exit code. */
  error?: string;
}
export interface StoredRun {
  seq: number;
  actor: string;
  command: string;
  created_at: string;
  result: RunRecord;
}
export const RUNS_KEPT = 500;
/** Every command a session runs stays with it as JSON, newest 500 per session. */
export async function recordRun(db: D1Database, session: { id: string; tenant_id: string; repo: string }, actor: string, command: string, result: RunRecord): Promise<void> {
  const runId = crypto.randomUUID();
  await db.batch([
    db.prepare("INSERT INTO cd_runs (run_id, session_id, tenant_id, actor, command, result, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(runId, session.id, session.tenant_id, actor, command, JSON.stringify(result), now()),
    db.prepare("DELETE FROM cd_runs WHERE session_id = ? AND seq <= (SELECT MAX(seq) FROM cd_runs WHERE session_id = ?) - ?").bind(session.id, session.id, RUNS_KEPT),
  ]);
  // The graph holds the shape of the run (who ran it, what it touched, how it ended); the output stays in cd_runs.
  const sessionNode = { kind: "code_session", ref: session.id };
  const runNode = { kind: "code_run", ref: runId, props: { code: result.code, timed_out: result.timed_out, seconds: result.seconds, failed_to_start: result.error ? true : false } };
  const edges: GraphEdge[] = [
    { from: sessionNode, rel: "ran", to: runNode },
    { from: { kind: "person", ref: actor, shared: true }, rel: "ran", to: runNode },
    ...result.files.map((f) => ({ from: runNode, rel: f.deleted ? "deleted" : "changed", to: { kind: "file", ref: `${session.repo}:${f.path}`, shared: true, props: { path: f.path.slice(0, 300) } }, props: { bytes: f.bytes } })),
  ];
  await link(db, session.tenant_id, session.id, edges).catch((e) => console.error("code-api graph", String(e).slice(0, 200)));
}
export async function listRuns(db: D1Database, tenant: string, id: string, limit = 100): Promise<StoredRun[]> {
  const r = await db
    .prepare("SELECT seq, actor, command, result, created_at FROM cd_runs WHERE tenant_id = ? AND session_id = ? ORDER BY seq DESC LIMIT ?")
    .bind(tenant, id, limit)
    .all<Omit<StoredRun, "result"> & { result: string }>();
  return r.results.map((x) => ({ ...x, result: JSON.parse(x.result) as RunRecord })).reverse();
}
export const setModel = (db: D1Database, id: string, model: string) => db.prepare("UPDATE cd_sessions SET model = ? WHERE id = ?").bind(model, id).run();

const LOCK_MS = 4 * 60_000;
/** One writer at a time. The lock expires by itself if a browser disconnects mid-run. */
export async function lock(db: D1Database, id: string): Promise<string> {
  const token = crypto.randomUUID();
  const r = await db.prepare("UPDATE cd_sessions SET lock_token = ?, lock_ms = ? WHERE id = ? AND lock_ms < ?").bind(token, Date.now() + LOCK_MS, id, Date.now()).run();
  if (!r.meta.changes) throw new ApiError("This session is still working on the last request. Wait for it to finish.", 409);
  return token;
}
export async function renew(db: D1Database, id: string, token: string): Promise<void> {
  const r = await db.prepare("UPDATE cd_sessions SET lock_ms = ? WHERE id = ? AND lock_token = ?").bind(Date.now() + LOCK_MS, id, token).run();
  if (!r.meta.changes) throw new ApiError("Another request took over this session.", 409);
}
export const unlock = (db: D1Database, id: string, token: string) => db.prepare("UPDATE cd_sessions SET lock_token = NULL, lock_ms = 0 WHERE id = ? AND lock_token = ?").bind(id, token).run();

export async function listDrafts(db: D1Database, id: string): Promise<Draft[]> {
  return (await db.prepare("SELECT path, content, original, mode FROM cd_files WHERE session_id = ? ORDER BY path").bind(id).all<Draft>()).results;
}
/** Saves a draft, or drops it when it matches the repository again. Every change moves the revision. */
export async function saveDraft(db: D1Database, id: string, d: Draft): Promise<void> {
  await db.batch([
    d.content === d.original
      ? db.prepare("DELETE FROM cd_files WHERE session_id = ? AND path = ?").bind(id, d.path)
      : db.prepare("INSERT INTO cd_files (session_id, path, content, original, mode) VALUES (?, ?, ?, ?, ?) ON CONFLICT (session_id, path) DO UPDATE SET content = excluded.content").bind(id, d.path, d.content, d.original, d.mode),
    db.prepare("UPDATE cd_sessions SET revision = revision + 1, updated_at = ? WHERE id = ?").bind(now(), id),
  ]);
}
/** Moves a session onto a newer commit together with its re-based drafts. */
export async function moveSession(db: D1Database, id: string, sha: string, drafts: Draft[]): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM cd_files WHERE session_id = ?").bind(id),
    ...drafts.map((d) => db.prepare("INSERT INTO cd_files (session_id, path, content, original, mode) VALUES (?, ?, ?, ?, ?)").bind(id, d.path, d.content, d.original, d.mode)),
    db.prepare("UPDATE cd_sessions SET head_sha = ?, revision = revision + 1, updated_at = ? WHERE id = ?").bind(sha, now(), id),
  ]);
}
export async function dropDraft(db: D1Database, id: string, path: string): Promise<void> {
  await db.batch([db.prepare("DELETE FROM cd_files WHERE session_id = ? AND path = ?").bind(id, path), db.prepare("UPDATE cd_sessions SET revision = revision + 1, updated_at = ? WHERE id = ?").bind(now(), id)]);
}
export async function recordCommit(db: D1Database, id: string, branch: string, sha: string): Promise<void> {
  await db.batch([db.prepare("DELETE FROM cd_files WHERE session_id = ?").bind(id), db.prepare("UPDATE cd_sessions SET branch = ?, head_sha = ?, revision = revision + 1, updated_at = ? WHERE id = ?").bind(branch, sha, now(), id)]);
}
export async function recordPull(db: D1Database, id: string, number: number, url: string): Promise<void> {
  await db.prepare("UPDATE cd_sessions SET pr_number = ?, pr_url = ? WHERE id = ?").bind(number, url, id).run();
  const s = await db.prepare("SELECT tenant_id, repo FROM cd_sessions WHERE id = ?").bind(id).first<{ tenant_id: string; repo: string }>();
  if (s) await link(db, s.tenant_id, id, [{ from: { kind: "code_session", ref: id }, rel: "opened", to: { kind: "pull_request", ref: `${s.repo}#${number}`, shared: true, props: { number } } }]).catch((e) => console.error("code-api graph", String(e).slice(0, 200)));
}

export interface Message {
  role: "user" | "assistant";
  content: string;
  steps: Step[];
  created_at: string;
}
export async function addMessage(db: D1Database, id: string, role: Message["role"], content: string, steps: Step[] = []): Promise<void> {
  await db.prepare("INSERT INTO cd_messages (session_id, role, content, steps, created_at) VALUES (?, ?, ?, ?, ?)").bind(id, role, content, JSON.stringify(steps), now()).run();
}
export async function listMessages(db: D1Database, id: string): Promise<Message[]> {
  const r = await db.prepare("SELECT role, content, steps, created_at FROM cd_messages WHERE session_id = ? ORDER BY seq DESC LIMIT 100").bind(id).all<Omit<Message, "steps"> & { steps: string }>();
  return r.results.map((m) => ({ ...m, steps: JSON.parse(m.steps) as Step[] })).reverse();
}
