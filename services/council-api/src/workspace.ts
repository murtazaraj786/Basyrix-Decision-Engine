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
  workspace_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', ts TEXT NOT NULL, updated_at TEXT NOT NULL, data TEXT NOT NULL)`;

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await db.prepare(SCHEMA).run();
  try {
    await db.prepare("ALTER TABLE workspaces ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'").run();
  } catch {
    // Existing D1 tables may already have the column; SQLite has no ADD COLUMN IF NOT EXISTS.
  }
  schemaReady = true;
}

async function loadRaw(db: D1Database, workspaceId: string, tenantId: string | null = "system"): Promise<Workspace | null> {
  await ensureSchema(db);
  const row = tenantId === null
    ? await db.prepare("SELECT * FROM workspaces WHERE workspace_id = ?").bind(workspaceId).first<{ data: string }>()
    : await db.prepare("SELECT * FROM workspaces WHERE workspace_id = ? AND tenant_id = ?").bind(workspaceId, tenantId).first<{ data: string }>();
  return row ? (JSON.parse(row.data) as Workspace) : null;
}

async function persist(db: D1Database, ws: Workspace, tenantId: string | null = "system"): Promise<void> {
  ws.updated_at = new Date().toISOString();
  if (tenantId === null) {
    await db.prepare("UPDATE workspaces SET data = ?, updated_at = ? WHERE workspace_id = ?").bind(JSON.stringify(ws), ws.updated_at, ws.workspace_id).run();
    return;
  }
  await db
    .prepare("UPDATE workspaces SET data = ?, updated_at = ? WHERE workspace_id = ? AND tenant_id = ?")
    .bind(JSON.stringify(ws), ws.updated_at, ws.workspace_id, tenantId)
    .run();
}

async function requireWorkspace(db: D1Database, workspaceId: string, tenantId: string | null = "system"): Promise<Workspace> {
  const ws = await loadRaw(db, workspaceId, tenantId);
  if (!ws) throw new WorkspaceError(`no workspace '${workspaceId}'`);
  return ws;
}

export async function createWorkspace(
  db: D1Database,
  input: { name: string; participants: string[] },
  tenantId = "system"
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
    .prepare("INSERT INTO workspaces (workspace_id, tenant_id, ts, updated_at, data) VALUES (?, ?, ?, ?, ?)")
    .bind(ws.workspace_id, tenantId, now, now, JSON.stringify(ws))
    .run();
  return ws;
}

export async function getWorkspace(db: D1Database, workspaceId: string, tenantId: string | null = "system"): Promise<Workspace | null> {
  return loadRaw(db, workspaceId, tenantId);
}

/** The one shared workspace every caller collaborates in by default — a well-known id instead of a random
 * UUID, so anyone hitting GET /workspaces/main lands in the same place with no out-of-band coordination. */
export const MAIN_WORKSPACE_ID = "main";

export function mainWorkspaceId(tenantId: string): string {
  return `${MAIN_WORKSPACE_ID}:${tenantId}`;
}

/** `persist: false` returns the empty workspace without writing it -- see the equivalent flag on
 * getOrCreateMainChatThread() in chat.ts for why a read-only caller must not create rows. */
export async function getOrCreateMainWorkspace(db: D1Database, tenantId = "system", persist = true): Promise<Workspace> {
  const id = mainWorkspaceId(tenantId);
  const existing = await loadRaw(db, id, tenantId);
  if (existing) return existing;
  await ensureSchema(db);
  const now = new Date().toISOString();
  const ws: Workspace = {
    workspace_id: id,
    name: "Basyrix Council — Shared Workspace",
    participants: [],
    context: [],
    tasks: [],
    created_at: now,
    updated_at: now,
  };
  if (!persist) return ws;
  // OR IGNORE: two concurrent first-callers can both race past the `existing` check above; the
  // loser's insert is a no-op rather than a primary-key error, and the re-fetch below returns
  // whichever row actually won.
  await db
    .prepare("INSERT OR IGNORE INTO workspaces (workspace_id, tenant_id, ts, updated_at, data) VALUES (?, ?, ?, ?, ?)")
    .bind(ws.workspace_id, tenantId, now, now, JSON.stringify(ws))
    .run();
  return (await loadRaw(db, id, tenantId))!;
}

export async function addContext(
  db: D1Database,
  workspaceId: string,
  input: { type: ContextEntryType; content: string; added_by: string },
  tenantId: string | null = "system"
): Promise<Workspace> {
  const ws = await requireWorkspace(db, workspaceId, tenantId);
  ws.context.push({ id: crypto.randomUUID(), created_at: new Date().toISOString(), ...input });
  await persist(db, ws, tenantId);
  return ws;
}

export async function addTask(
  db: D1Database,
  workspaceId: string,
  input: { title: string; assigned_to?: string },
  tenantId: string | null = "system"
): Promise<Workspace> {
  const ws = await requireWorkspace(db, workspaceId, tenantId);
  const now = new Date().toISOString();
  ws.tasks.push({ id: crypto.randomUUID(), title: input.title, assigned_to: input.assigned_to, status: "pending", created_at: now, updated_at: now });
  await persist(db, ws, tenantId);
  return ws;
}

export async function updateTask(
  db: D1Database,
  workspaceId: string,
  taskId: string,
  patch: { status?: TaskStatus; assigned_to?: string },
  tenantId: string | null = "system"
): Promise<Workspace> {
  const ws = await requireWorkspace(db, workspaceId, tenantId);
  const task = ws.tasks.find((t) => t.id === taskId);
  if (!task) throw new WorkspaceError(`workspace '${workspaceId}' has no task '${taskId}'`);
  if (patch.status !== undefined) task.status = patch.status;
  if (patch.assigned_to !== undefined) task.assigned_to = patch.assigned_to;
  task.updated_at = new Date().toISOString();
  await persist(db, ws, tenantId);
  return ws;
}

/**
 * Removes one task, or every task when taskId is omitted. Clearing an empty list succeeds (the
 * caller's intent, "leave me no tasks", holds either way); an unknown id does not, so a stale tab
 * learns the task was already gone instead of silently thinking it deleted something.
 */
export async function deleteTasks(db: D1Database, workspaceId: string, taskId?: string, tenantId: string | null = "system"): Promise<Workspace> {
  const ws = await requireWorkspace(db, workspaceId, tenantId);
  if (taskId === undefined) ws.tasks = [];
  else {
    const before = ws.tasks.length;
    ws.tasks = ws.tasks.filter((t) => t.id !== taskId);
    if (ws.tasks.length === before) throw new WorkspaceError(`workspace '${workspaceId}' has no task '${taskId}'`);
  }
  await persist(db, ws, tenantId);
  return ws;
}

/** The same for context entries (notes and logged council sessions). The session audit records
 * written by writeSession() live in their own table and are not touched. */
export async function deleteContext(db: D1Database, workspaceId: string, entryId?: string, tenantId: string | null = "system"): Promise<Workspace> {
  const ws = await requireWorkspace(db, workspaceId, tenantId);
  if (entryId === undefined) ws.context = [];
  else {
    const before = ws.context.length;
    ws.context = ws.context.filter((e) => e.id !== entryId);
    if (ws.context.length === before) throw new WorkspaceError(`workspace '${workspaceId}' has no context entry '${entryId}'`);
  }
  await persist(db, ws, tenantId);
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
  options: { goal: string; members: CouncilMember[]; chairman: CouncilMember; env: Env },
  tenantId: string | null = "system"
): Promise<{ workspace: Workspace; session: DeliberationRecord }> {
  await requireWorkspace(db, workspaceId, tenantId); // fail fast before spending a deliberation on a dead workspace
  const record = await runCouncil({
    members: options.members,
    chairman: options.chairman,
    query: `Break the following goal into a concrete, ordered task list, one task per line: ${options.goal}`,
    policies: {},
    env: options.env,
  });
  await writeSession(db, record, tenantId ?? "system");
  await addContext(db, workspaceId, { type: "council_session", content: record.session_id, added_by: "council" }, tenantId);
  let workspace = await requireWorkspace(db, workspaceId, tenantId);
  for (const title of splitIntoTasks(record.synthesis.final_answer)) {
    workspace = await addTask(db, workspaceId, { title }, tenantId);
  }
  return { workspace, session: record };
}
