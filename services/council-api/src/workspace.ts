import type { Env } from "./env";
import { runCouncil, writeSession, type DeliberationRecord } from "./council";
import type { CouncilMember } from "./reasoners";

/**
 * A shared workspace — the Tutti-inspired half of this service. Multiple participants (human or
 * agent, including the council itself) share context entries and a task list instead of each
 * holding their own copy and manually re-explaining state to one another.
 */
export class WorkspaceError extends Error {}

export type ContextEntryType = "note" | "file_ref" | "artifact" | "council_session";

export interface WorkspaceContextEntry {
  id: string;
  type: ContextEntryType;
  content: string;
  added_by: string;
  created_at: string;
}

export type TaskStatus = "pending" | "in_progress" | "done" | "blocked";

export interface WorkspaceTask {
  id: string;
  title: string;
  status: TaskStatus;
  assigned_to?: string;
  created_at: string;
  updated_at: string;
}

export interface Workspace {
  workspace_id: string;
  name: string;
  participants: string[];
  context: WorkspaceContextEntry[];
  tasks: WorkspaceTask[];
  created_at: string;
  updated_at: string;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS workspaces (
  workspace_id TEXT PRIMARY KEY, ts TEXT NOT NULL, updated_at TEXT NOT NULL, data TEXT NOT NULL)`;

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await db.prepare(SCHEMA).run();
  schemaReady = true;
}

async function loadRaw(db: D1Database, workspaceId: string): Promise<Workspace | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM workspaces WHERE workspace_id = ?").bind(workspaceId).first<{ data: string }>();
  return row ? (JSON.parse(row.data) as Workspace) : null;
}

async function persist(db: D1Database, ws: Workspace): Promise<void> {
  ws.updated_at = new Date().toISOString();
  await db
    .prepare("UPDATE workspaces SET data = ?, updated_at = ? WHERE workspace_id = ?")
    .bind(JSON.stringify(ws), ws.updated_at, ws.workspace_id)
    .run();
}

async function requireWorkspace(db: D1Database, workspaceId: string): Promise<Workspace> {
  const ws = await loadRaw(db, workspaceId);
  if (!ws) throw new WorkspaceError(`no workspace '${workspaceId}'`);
  return ws;
}

export async function createWorkspace(
  db: D1Database,
  input: { name: string; participants: string[] }
): Promise<Workspace> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  const ws: Workspace = {
    workspace_id: crypto.randomUUID(),
    name: input.name,
    participants: input.participants,
    context: [],
    tasks: [],
    created_at: now,
    updated_at: now,
  };
  await db
    .prepare("INSERT INTO workspaces (workspace_id, ts, updated_at, data) VALUES (?, ?, ?, ?)")
    .bind(ws.workspace_id, now, now, JSON.stringify(ws))
    .run();
  return ws;
}

export async function getWorkspace(db: D1Database, workspaceId: string): Promise<Workspace | null> {
  return loadRaw(db, workspaceId);
}

/** The one shared workspace every caller collaborates in by default — a well-known id instead of a random
 * UUID, so anyone hitting GET /workspaces/main lands in the same place with no out-of-band coordination. */
export const MAIN_WORKSPACE_ID = "main";

export async function getOrCreateMainWorkspace(db: D1Database): Promise<Workspace> {
  const existing = await loadRaw(db, MAIN_WORKSPACE_ID);
  if (existing) return existing;
  await ensureSchema(db);
  const now = new Date().toISOString();
  const ws: Workspace = {
    workspace_id: MAIN_WORKSPACE_ID,
    name: "Basyrix Council — Shared Workspace",
    participants: [],
    context: [],
    tasks: [],
    created_at: now,
    updated_at: now,
  };
  // OR IGNORE: two concurrent first-callers can both race past the `existing` check above; the
  // loser's insert is a no-op rather than a primary-key error, and the re-fetch below returns
  // whichever row actually won.
  await db
    .prepare("INSERT OR IGNORE INTO workspaces (workspace_id, ts, updated_at, data) VALUES (?, ?, ?, ?)")
    .bind(ws.workspace_id, now, now, JSON.stringify(ws))
    .run();
  return (await loadRaw(db, MAIN_WORKSPACE_ID))!;
}

export async function addContext(
  db: D1Database,
  workspaceId: string,
  input: { type: ContextEntryType; content: string; added_by: string }
): Promise<Workspace> {
  const ws = await requireWorkspace(db, workspaceId);
  ws.context.push({ id: crypto.randomUUID(), created_at: new Date().toISOString(), ...input });
  await persist(db, ws);
  return ws;
}

export async function addTask(
  db: D1Database,
  workspaceId: string,
  input: { title: string; assigned_to?: string }
): Promise<Workspace> {
  const ws = await requireWorkspace(db, workspaceId);
  const now = new Date().toISOString();
  ws.tasks.push({ id: crypto.randomUUID(), title: input.title, assigned_to: input.assigned_to, status: "pending", created_at: now, updated_at: now });
  await persist(db, ws);
  return ws;
}

export async function updateTask(
  db: D1Database,
  workspaceId: string,
  taskId: string,
  patch: { status?: TaskStatus; assigned_to?: string }
): Promise<Workspace> {
  const ws = await requireWorkspace(db, workspaceId);
  const task = ws.tasks.find((t) => t.id === taskId);
  if (!task) throw new WorkspaceError(`workspace '${workspaceId}' has no task '${taskId}'`);
  if (patch.status !== undefined) task.status = patch.status;
  if (patch.assigned_to !== undefined) task.assigned_to = patch.assigned_to;
  task.updated_at = new Date().toISOString();
  await persist(db, ws);
  return ws;
}

/** Splits a synthesis into one task per line when it reads like a list; otherwise the whole thing becomes a single task. */
function splitIntoTasks(text: string): string[] {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.replace(/^[-*•]\s*|^\d+[.)]\s*/, "").trim())
    .filter(Boolean);
  return lines.length > 1 ? lines : [text.trim() || "Untitled task"];
}

/**
 * Tutti's "goal to tasks" feature, but decomposed by the council rather than a single model —
 * the same deliberate-then-govern shape as the rest of this service, applied to task planning.
 */
export async function decomposeGoal(
  db: D1Database,
  workspaceId: string,
  options: { goal: string; members: CouncilMember[]; chairman: CouncilMember; env: Env }
): Promise<{ workspace: Workspace; session: DeliberationRecord }> {
  await requireWorkspace(db, workspaceId); // fail fast before spending a deliberation on a dead workspace
  const record = await runCouncil({
    members: options.members,
    chairman: options.chairman,
    query: `Break the following goal into a concrete, ordered task list, one task per line: ${options.goal}`,
    policies: {},
    env: options.env,
  });
  await writeSession(db, record);
  await addContext(db, workspaceId, { type: "council_session", content: record.session_id, added_by: "council" });
  let workspace = await requireWorkspace(db, workspaceId);
  for (const title of splitIntoTasks(record.synthesis.final_answer)) {
    workspace = await addTask(db, workspaceId, { title });
  }
  return { workspace, session: record };
}
