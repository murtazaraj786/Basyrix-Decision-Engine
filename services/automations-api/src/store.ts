import { migrateOnce, schemaFingerprint } from "../../shared/migrate";
/**
 * Persistence for app/automation.html's designer: named, saved workflow definitions (so a
 * workflow survives a page refresh instead of living only in the canvas's in-memory state) and a
 * history of runs against each one. This service doesn't compile or execute Fabric DSL -- it just
 * stores whatever JSON the designer built (`workflow`) opaquely; secops-api remains the only thing
 * that actually understands the DSL.
 */
export class StoreError extends Error {}

export interface SavedWorkflow {
  id: string;
  tenant_id: string;
  name: string;
  trigger_event: string;
  workflow: unknown;
  created_at: string;
  updated_at: string;
}

export interface WorkflowSummary {
  id: string;
  tenant_id: string;
  name: string;
  updated_at: string;
}

export interface WorkflowRunRecord {
  id: string;
  tenant_id: string;
  workflow_id: string;
  ts: string;
  halted: boolean;
  summary: string;
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS saved_workflows (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', name TEXT NOT NULL, trigger_event TEXT NOT NULL,
    workflow TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS workflow_runs (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', workflow_id TEXT NOT NULL, ts TEXT NOT NULL,
    halted INTEGER NOT NULL, summary TEXT NOT NULL)`,
];

const GUARDED = [
  "ALTER TABLE saved_workflows ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'",
  "ALTER TABLE workflow_runs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'",
];
const SCHEMA_VERSION = schemaFingerprint([...SCHEMA, ...GUARDED]);

let schemaReady = false;
/** One version check per cold isolate; the migration only when the statements changed (shared/migrate.ts). */
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await migrateOnce(db, "automations", SCHEMA_VERSION, async () => {
    for (const stmt of SCHEMA) await db.prepare(stmt).run();
    for (const stmt of GUARDED) {
      try {
        await db.prepare(stmt).run();
      } catch {
        // Existing D1 tables may already have the column; SQLite has no ADD COLUMN IF NOT EXISTS.
      }
    }
  });
  schemaReady = true;
}

function toWorkflow(row: { id: string; tenant_id?: string; name: string; trigger_event: string; workflow: string; created_at: string; updated_at: string }): SavedWorkflow {
  return { ...row, tenant_id: row.tenant_id ?? "system", workflow: JSON.parse(row.workflow) };
}

export async function listWorkflows(db: D1Database, tenantId: string | null = "system"): Promise<WorkflowSummary[]> {
  await ensureSchema(db);
  const { results } = tenantId === null
    ? await db.prepare("SELECT id, tenant_id, name, updated_at FROM saved_workflows ORDER BY updated_at DESC").all<WorkflowSummary>()
    : await db.prepare("SELECT id, tenant_id, name, updated_at FROM saved_workflows WHERE tenant_id = ? ORDER BY updated_at DESC").bind(tenantId).all<WorkflowSummary>();
  return (results ?? []).map((row) => ({ ...row, tenant_id: row.tenant_id ?? "system" }));
}

export async function createWorkflow(
  db: D1Database,
  input: { name: string; trigger_event: string; workflow: unknown },
  tenantId = "system"
): Promise<SavedWorkflow> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  const row = {
    id: crypto.randomUUID(),
    tenant_id: tenantId,
    name: input.name,
    trigger_event: input.trigger_event,
    workflow: input.workflow,
    created_at: now,
    updated_at: now,
  };
  await db
    .prepare("INSERT INTO saved_workflows (id, tenant_id, name, trigger_event, workflow, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(row.id, row.tenant_id, row.name, row.trigger_event, JSON.stringify(row.workflow), row.created_at, row.updated_at)
    .run();
  return row;
}

export async function getWorkflow(db: D1Database, id: string, tenantId: string | null = "system"): Promise<SavedWorkflow | null> {
  await ensureSchema(db);
  const row = tenantId === null
    ? await db.prepare("SELECT * FROM saved_workflows WHERE id = ?").bind(id).first<Parameters<typeof toWorkflow>[0]>()
    : await db.prepare("SELECT * FROM saved_workflows WHERE id = ? AND tenant_id = ?").bind(id, tenantId).first<Parameters<typeof toWorkflow>[0]>();
  return row ? toWorkflow(row) : null;
}

export async function updateWorkflow(
  db: D1Database,
  id: string,
  patch: { name?: string; trigger_event?: string; workflow?: unknown },
  tenantId: string | null = "system"
): Promise<SavedWorkflow> {
  const existing = await getWorkflow(db, id, tenantId);
  if (!existing) throw new StoreError(`no saved workflow '${id}'`);
  const updated: SavedWorkflow = {
    ...existing,
    name: patch.name ?? existing.name,
    trigger_event: patch.trigger_event ?? existing.trigger_event,
    workflow: patch.workflow ?? existing.workflow,
    updated_at: new Date().toISOString(),
  };
  await db
    .prepare(tenantId === null ? "UPDATE saved_workflows SET name = ?, trigger_event = ?, workflow = ?, updated_at = ? WHERE id = ?" : "UPDATE saved_workflows SET name = ?, trigger_event = ?, workflow = ?, updated_at = ? WHERE id = ? AND tenant_id = ?")
    .bind(...(tenantId === null ? [updated.name, updated.trigger_event, JSON.stringify(updated.workflow), updated.updated_at, id] : [updated.name, updated.trigger_event, JSON.stringify(updated.workflow), updated.updated_at, id, tenantId]))
    .run();
  return updated;
}

export async function deleteWorkflow(db: D1Database, id: string, tenantId: string | null = "system"): Promise<void> {
  const existing = await getWorkflow(db, id, tenantId);
  if (!existing) throw new StoreError(`no saved workflow '${id}'`);
  await ensureSchema(db);
  if (tenantId === null) {
    await db.prepare("DELETE FROM saved_workflows WHERE id = ?").bind(id).run();
    await db.prepare("DELETE FROM workflow_runs WHERE workflow_id = ?").bind(id).run();
    return;
  }
  await db.prepare("DELETE FROM saved_workflows WHERE id = ? AND tenant_id = ?").bind(id, tenantId).run();
  await db.prepare("DELETE FROM workflow_runs WHERE workflow_id = ? AND tenant_id = ?").bind(id, tenantId).run();
}

export async function addRun(
  db: D1Database,
  workflowId: string,
  input: { halted: boolean; summary: string },
  tenantId: string | null = "system"
): Promise<WorkflowRunRecord> {
  const existing = await getWorkflow(db, workflowId, tenantId);
  if (!existing) throw new StoreError(`no saved workflow '${workflowId}'`);
  await ensureSchema(db);
  const run: WorkflowRunRecord = {
    id: crypto.randomUUID(),
    tenant_id: existing.tenant_id,
    workflow_id: workflowId,
    ts: new Date().toISOString(),
    halted: input.halted,
    summary: input.summary,
  };
  await db
    .prepare("INSERT INTO workflow_runs (id, tenant_id, workflow_id, ts, halted, summary) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(run.id, run.tenant_id, run.workflow_id, run.ts, run.halted ? 1 : 0, run.summary)
    .run();
  return run;
}

export async function listRuns(db: D1Database, workflowId: string, tenantId: string | null = "system"): Promise<WorkflowRunRecord[]> {
  const existing = await getWorkflow(db, workflowId, tenantId);
  if (!existing) throw new StoreError(`no saved workflow '${workflowId}'`);
  await ensureSchema(db);
  const { results } = tenantId === null
    ? await db.prepare("SELECT * FROM workflow_runs WHERE workflow_id = ? ORDER BY ts DESC").bind(workflowId).all<{ id: string; tenant_id?: string; workflow_id: string; ts: string; halted: number; summary: string }>()
    : await db.prepare("SELECT * FROM workflow_runs WHERE workflow_id = ? AND tenant_id = ? ORDER BY ts DESC").bind(workflowId, tenantId).all<{ id: string; tenant_id?: string; workflow_id: string; ts: string; halted: number; summary: string }>();
  return (results ?? []).map((r) => ({ ...r, tenant_id: r.tenant_id ?? "system", halted: Boolean(r.halted) }));
}
