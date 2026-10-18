/**
 * D1 persistence for Basyrix Operate. Every row carries tenant_id and every query filters on it:
 * Operate holds a customer's ledgers, budgets and HR cases, so it is scoped to the caller's own
 * tenant even for the platform admin role (no cross-tenant reads, unlike the security apps).
 *
 * Ledger lines store the source account as it appeared in the file. Which reporting account it
 * belongs to comes from `mappings` at query time, so fixing a mapping once corrects every period
 * already loaded, and the uploaded file is never rewritten.
 */
import { migrateOnce, schemaFingerprint } from "../../shared/migrate";
import { DEFAULT_ACCOUNTS, type Account, type AccountType, type FxRate, type ParsedLine, type SignConvention } from "./fpa";

export class StoreError extends Error {
  constructor(message: string, readonly status: 400 | 404 | 409 | 422 = 400) {
    super(message);
  }
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS op_accounts (tenant_id TEXT NOT NULL, code TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL,
    grp TEXT, intercompany INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (tenant_id, code))`,
  `CREATE TABLE IF NOT EXISTS op_mappings (tenant_id TEXT NOT NULL, source_key TEXT NOT NULL, source TEXT NOT NULL, code TEXT,
    method TEXT NOT NULL, confidence REAL NOT NULL, suggested TEXT, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_key))`,
  `CREATE TABLE IF NOT EXISTS op_fx (tenant_id TEXT NOT NULL, currency TEXT NOT NULL, period TEXT NOT NULL, rate REAL NOT NULL,
    PRIMARY KEY (tenant_id, currency, period))`,
  `CREATE TABLE IF NOT EXISTS op_datasets (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
    status TEXT NOT NULL, currency TEXT NOT NULL, convention TEXT NOT NULL, source_name TEXT, line_count INTEGER NOT NULL,
    period_from TEXT, period_to TEXT, entities TEXT NOT NULL, rejected TEXT NOT NULL, columns TEXT NOT NULL, parent_id TEXT,
    created_by TEXT NOT NULL, created_at TEXT NOT NULL, submitted_by TEXT, submitted_at TEXT, approved_by TEXT, approved_at TEXT,
    locked_by TEXT, locked_at TEXT, revision INTEGER NOT NULL DEFAULT 1)`,
  `CREATE INDEX IF NOT EXISTS op_datasets_tenant ON op_datasets (tenant_id, kind, created_at)`,
  `CREATE TABLE IF NOT EXISTS op_lines (tenant_id TEXT NOT NULL, dataset_id TEXT NOT NULL, entity TEXT NOT NULL, source TEXT NOT NULL,
    source_key TEXT NOT NULL, period TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS op_lines_dataset ON op_lines (tenant_id, dataset_id, period)`,
  `CREATE INDEX IF NOT EXISTS op_lines_cover ON op_lines (tenant_id, entity, period)`,
  `CREATE TABLE IF NOT EXISTS op_cases (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, module TEXT NOT NULL, kind TEXT NOT NULL,
    state TEXT NOT NULL, title TEXT NOT NULL, owner TEXT, due TEXT, priority TEXT, data TEXT NOT NULL, created_by TEXT NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1)`,
  `CREATE INDEX IF NOT EXISTS op_cases_queue ON op_cases (tenant_id, module, state, updated_at)`,
  `CREATE TABLE IF NOT EXISTS op_tasks (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, case_id TEXT NOT NULL, dedupe_key TEXT NOT NULL UNIQUE,
    data TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS op_audit (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, at TEXT NOT NULL, actor TEXT NOT NULL,
    entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS op_audit_entity ON op_audit (tenant_id, entity_type, entity_id, at)`,
  `CREATE INDEX IF NOT EXISTS op_audit_recent ON op_audit (tenant_id, at)`,
  `CREATE TABLE IF NOT EXISTS op_settings (tenant_id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS op_sources (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, owner TEXT,
    expectations TEXT NOT NULL, last_profile TEXT, last_result TEXT, last_loaded_at TEXT, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS op_profiles (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, source_id TEXT NOT NULL, at TEXT NOT NULL,
    profile TEXT NOT NULL, result TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS op_profiles_source ON op_profiles (tenant_id, source_id, at)`,
];
const VERSION = schemaFingerprint(SCHEMA);
const ready = new WeakSet<D1Database>();

export async function ensureSchema(db: D1Database): Promise<void> {
  if (ready.has(db)) return;
  await migrateOnce(db, "operate", VERSION, async () => {
    for (const stmt of SCHEMA) await db.prepare(stmt).run();
  });
  ready.add(db);
}

export const sourceKey = (source: string) => source.trim().toLowerCase().replace(/\s+/g, " ");

// ---------------------------------------------------------------- settings

export interface Settings {
  group_currency: string;
  company_name: string;
  /** Variance needs to clear both to be called material. */
  variance_abs_minor: number;
  variance_pct: number;
  freezes: Array<{ name: string; start: string; end: string }>;
}

export const DEFAULT_SETTINGS: Settings = { group_currency: "GBP", company_name: "", variance_abs_minor: 500_000, variance_pct: 5, freezes: [] };

export async function getSettings(db: D1Database, tenant: string): Promise<Settings> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT data FROM op_settings WHERE tenant_id = ?").bind(tenant).first<{ data: string }>();
  return { ...DEFAULT_SETTINGS, ...(row ? JSON.parse(row.data) : {}) };
}

export async function saveSettings(db: D1Database, tenant: string, settings: Settings): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare("INSERT INTO op_settings (tenant_id, data, updated_at) VALUES (?, ?, ?) ON CONFLICT (tenant_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at")
    .bind(tenant, JSON.stringify(settings), new Date().toISOString())
    .run();
}

// ---------------------------------------------------------------- audit

export async function audit(db: D1Database, tenant: string, actor: string, entityType: string, entityId: string, event: string, detail: unknown = {}): Promise<void> {
  await db
    .prepare("INSERT INTO op_audit (id, tenant_id, at, actor, entity_type, entity_id, event, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(crypto.randomUUID(), tenant, new Date().toISOString(), actor, entityType, entityId, event, JSON.stringify(detail))
    .run();
}

export interface AuditRow {
  id: string;
  at: string;
  actor: string;
  entity_type: string;
  entity_id: string;
  event: string;
  detail: unknown;
}

export async function listAudit(db: D1Database, tenant: string, filter: { entity_type?: string; entity_id?: string; limit?: number }): Promise<AuditRow[]> {
  await ensureSchema(db);
  const where = ["tenant_id = ?"];
  const binds: unknown[] = [tenant];
  if (filter.entity_type) {
    where.push("entity_type = ?");
    binds.push(filter.entity_type);
  }
  if (filter.entity_id) {
    where.push("entity_id = ?");
    binds.push(filter.entity_id);
  }
  const limit = Math.max(1, Math.min(500, filter.limit ?? 100));
  const { results } = await db
    .prepare(`SELECT id, at, actor, entity_type, entity_id, event, detail FROM op_audit WHERE ${where.join(" AND ")} ORDER BY at DESC LIMIT ${limit}`)
    .bind(...binds)
    .all<AuditRow & { detail: string }>();
  return (results ?? []).map((r) => ({ ...r, detail: JSON.parse(r.detail) }));
}

// ---------------------------------------------------------------- chart of accounts and mappings

export async function listAccounts(db: D1Database, tenant: string): Promise<Account[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT code, name, type, grp, intercompany FROM op_accounts WHERE tenant_id = ? ORDER BY code").bind(tenant).all<{ code: string; name: string; type: AccountType; grp: string | null; intercompany: number }>();
  if (!results?.length) return DEFAULT_ACCOUNTS;
  return results.map((r) => ({ code: r.code, name: r.name, type: r.type, group: r.grp ?? undefined, intercompany: !!r.intercompany }));
}

export async function saveAccounts(db: D1Database, tenant: string, accounts: Account[]): Promise<void> {
  await ensureSchema(db);
  await db.batch([
    db.prepare("DELETE FROM op_accounts WHERE tenant_id = ?").bind(tenant),
    ...accounts.map((a) =>
      db.prepare("INSERT INTO op_accounts (tenant_id, code, name, type, grp, intercompany) VALUES (?, ?, ?, ?, ?, ?)").bind(tenant, a.code, a.name, a.type, a.group ?? null, a.intercompany ? 1 : 0)
    ),
  ]);
}

export interface MappingRow {
  source_key: string;
  source: string;
  code: string | null;
  method: string;
  confidence: number;
  suggested: string | null;
  updated_by: string;
  updated_at: string;
}

export async function listMappings(db: D1Database, tenant: string): Promise<MappingRow[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT source_key, source, code, method, confidence, suggested, updated_by, updated_at FROM op_mappings WHERE tenant_id = ? ORDER BY code IS NOT NULL, source_key").bind(tenant).all<MappingRow>();
  return results ?? [];
}

export async function upsertMappings(db: D1Database, tenant: string, rows: Array<Omit<MappingRow, "updated_at">>, opts: { keepManual: boolean }): Promise<void> {
  if (!rows.length) return;
  await ensureSchema(db);
  const now = new Date().toISOString();
  // A person's mapping is never overwritten by a later automatic suggestion.
  const guard = opts.keepManual ? " WHERE op_mappings.method <> 'manual'" : "";
  const stmts = rows.map((r) =>
    db
      .prepare(
        `INSERT INTO op_mappings (tenant_id, source_key, source, code, method, confidence, suggested, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (tenant_id, source_key) DO UPDATE SET code = excluded.code, method = excluded.method, confidence = excluded.confidence,
         suggested = excluded.suggested, updated_by = excluded.updated_by, updated_at = excluded.updated_at${guard}`
      )
      .bind(tenant, r.source_key, r.source, r.code, r.method, r.confidence, r.suggested, r.updated_by, now)
  );
  for (let i = 0; i < stmts.length; i += 400) await db.batch(stmts.slice(i, i + 400));
}

// ---------------------------------------------------------------- FX

export async function listFx(db: D1Database, tenant: string): Promise<FxRate[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT currency, period, rate FROM op_fx WHERE tenant_id = ? ORDER BY period, currency").bind(tenant).all<FxRate>();
  return results ?? [];
}

export async function upsertFx(db: D1Database, tenant: string, rates: FxRate[]): Promise<void> {
  await ensureSchema(db);
  const stmts = rates.map((r) =>
    db.prepare("INSERT INTO op_fx (tenant_id, currency, period, rate) VALUES (?, ?, ?, ?) ON CONFLICT (tenant_id, currency, period) DO UPDATE SET rate = excluded.rate").bind(tenant, r.currency, r.period, r.rate)
  );
  for (let i = 0; i < stmts.length; i += 400) await db.batch(stmts.slice(i, i + 400));
}

// ---------------------------------------------------------------- datasets and versions

export type DatasetKind = "actual" | "budget" | "forecast";
export type DatasetStatus = "draft" | "submitted" | "approved" | "locked" | "superseded";

export interface Dataset {
  id: string;
  name: string;
  kind: DatasetKind;
  status: DatasetStatus;
  currency: string;
  convention: SignConvention;
  source_name: string | null;
  line_count: number;
  period_from: string | null;
  period_to: string | null;
  entities: string[];
  rejected: Array<{ row: number; reason: string }>;
  columns: Record<string, string | null>;
  parent_id: string | null;
  created_by: string;
  created_at: string;
  submitted_by: string | null;
  submitted_at: string | null;
  approved_by: string | null;
  approved_at: string | null;
  locked_by: string | null;
  locked_at: string | null;
  revision: number;
}

type DatasetRow = Omit<Dataset, "entities" | "rejected" | "columns"> & { entities: string; rejected: string; columns: string };
const toDataset = (r: DatasetRow): Dataset => ({ ...r, entities: JSON.parse(r.entities), rejected: JSON.parse(r.rejected), columns: JSON.parse(r.columns) });

export async function listDatasets(db: D1Database, tenant: string): Promise<Dataset[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM op_datasets WHERE tenant_id = ? ORDER BY created_at DESC").bind(tenant).all<DatasetRow>();
  return (results ?? []).map(toDataset);
}

export async function getDataset(db: D1Database, tenant: string, id: string): Promise<Dataset | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM op_datasets WHERE tenant_id = ? AND id = ?").bind(tenant, id).first<DatasetRow>();
  return row ? toDataset(row) : null;
}

const LINE_COLS = 8;
const ROWS_PER_INSERT = Math.floor(100 / LINE_COLS); // D1 caps bound parameters at 100 per statement

function lineInserts(db: D1Database, tenant: string, datasetId: string, lines: ParsedLine[]): D1PreparedStatement[] {
  const out: D1PreparedStatement[] = [];
  for (let i = 0; i < lines.length; i += ROWS_PER_INSERT) {
    const chunk = lines.slice(i, i + ROWS_PER_INSERT);
    const placeholders = chunk.map(() => "(?, ?, ?, ?, ?, ?, ?, ?)").join(", ");
    const binds = chunk.flatMap((l) => [tenant, datasetId, l.entity, l.source_account, sourceKey(l.source_account), l.period, l.amount_minor, l.currency]);
    out.push(db.prepare(`INSERT INTO op_lines (tenant_id, dataset_id, entity, source, source_key, period, amount_minor, currency) VALUES ${placeholders}`).bind(...binds));
  }
  return out;
}

/**
 * Saves a parsed file as a dataset. For actuals, a new load replaces the same entity and months in
 * any earlier actuals (the latest export of a month wins, which is how re-running a close works),
 * except that a locked month can never be overwritten: that is the point of locking it.
 */
export async function createDataset(
  db: D1Database,
  tenant: string,
  actor: string,
  input: { name: string; kind: DatasetKind; currency: string; source_name: string | null; parent_id?: string | null; convention: SignConvention; lines: ParsedLine[]; rejected: Dataset["rejected"]; columns: Dataset["columns"] }
): Promise<{ dataset: Dataset; replaced: Array<{ dataset_id: string; entity: string; period: string }> }> {
  await ensureSchema(db);
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const periods = [...new Set(input.lines.map((l) => l.period))].sort();
  const entities = [...new Set(input.lines.map((l) => l.entity))].sort();
  const replaced: Array<{ dataset_id: string; entity: string; period: string }> = [];
  if (input.kind === "actual" && input.lines.length) {
    const covered = new Set(input.lines.map((l) => `${l.entity}\u0000${l.period}`));
    const { results } = await db
      .prepare(
        `SELECT l.dataset_id, l.entity, l.period, d.status, d.name FROM op_lines l JOIN op_datasets d ON d.id = l.dataset_id AND d.tenant_id = l.tenant_id
         WHERE l.tenant_id = ? AND d.kind = 'actual' AND l.period BETWEEN ? AND ? GROUP BY l.dataset_id, l.entity, l.period`
      )
      .bind(tenant, periods[0], periods[periods.length - 1])
      .all<{ dataset_id: string; entity: string; period: string; status: DatasetStatus; name: string }>();
    for (const r of results ?? []) {
      if (!covered.has(`${r.entity}\u0000${r.period}`)) continue;
      if (r.status === "locked") throw new StoreError(`${r.period} for ${r.entity} is locked in "${r.name}". Unlock is not possible; load the correction as an adjustment in an open month.`, 409);
      replaced.push({ dataset_id: r.dataset_id, entity: r.entity, period: r.period });
    }
  }
  const stmts: D1PreparedStatement[] = [
    ...replaced.map((r) => db.prepare("DELETE FROM op_lines WHERE tenant_id = ? AND dataset_id = ? AND entity = ? AND period = ?").bind(tenant, r.dataset_id, r.entity, r.period)),
    db
      .prepare(
        `INSERT INTO op_datasets (id, tenant_id, name, kind, status, currency, convention, source_name, line_count, period_from, period_to, entities, rejected, columns, parent_id, created_by, created_at, revision)
         VALUES (?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`
      )
      .bind(id, tenant, input.name, input.kind, input.currency, input.convention, input.source_name, input.lines.length, periods[0] ?? null, periods[periods.length - 1] ?? null, JSON.stringify(entities), JSON.stringify(input.rejected.slice(0, 500)), JSON.stringify(input.columns), input.parent_id ?? null, actor, now),
    ...lineInserts(db, tenant, id, input.lines),
  ];
  // D1 runs a batch as one transaction, so a failed load leaves nothing half-written. Very large
  // files are split, with the dataset row first so a partial load is visible, never silent.
  for (let i = 0; i < stmts.length; i += 500) await db.batch(stmts.slice(i, i + 500));
  if (replaced.length) {
    const touched = [...new Set(replaced.map((r) => r.dataset_id))];
    for (const d of touched) {
      await db.prepare("UPDATE op_datasets SET line_count = (SELECT COUNT(*) FROM op_lines WHERE tenant_id = ? AND dataset_id = ?) WHERE tenant_id = ? AND id = ?").bind(tenant, d, tenant, d).run();
    }
  }
  return { dataset: (await getDataset(db, tenant, id))!, replaced };
}

export async function updateDatasetStatus(db: D1Database, tenant: string, id: string, revision: number, patch: Partial<Pick<Dataset, "status" | "submitted_by" | "submitted_at" | "approved_by" | "approved_at" | "locked_by" | "locked_at">>): Promise<Dataset> {
  const keys = Object.keys(patch) as Array<keyof typeof patch>;
  const res = await db
    .prepare(`UPDATE op_datasets SET ${keys.map((k) => `${k} = ?`).join(", ")}, revision = revision + 1 WHERE tenant_id = ? AND id = ? AND revision = ?`)
    .bind(...keys.map((k) => patch[k] ?? null), tenant, id, revision)
    .run();
  if (!res.meta.changes) throw new StoreError("Someone else changed this version. Reload and try again.", 409);
  return (await getDataset(db, tenant, id))!;
}

/** Superseding an approved budget when a new one is approved: one approved budget at a time. */
export async function supersedeOthers(db: D1Database, tenant: string, kind: DatasetKind, keepId: string): Promise<void> {
  await db.prepare("UPDATE op_datasets SET status = 'superseded', revision = revision + 1 WHERE tenant_id = ? AND kind = ? AND status = 'approved' AND id <> ?").bind(tenant, kind, keepId).run();
}

export async function deleteDataset(db: D1Database, tenant: string, id: string): Promise<void> {
  await db.batch([db.prepare("DELETE FROM op_lines WHERE tenant_id = ? AND dataset_id = ?").bind(tenant, id), db.prepare("DELETE FROM op_datasets WHERE tenant_id = ? AND id = ?").bind(tenant, id)]);
}

export async function cloneDataset(db: D1Database, tenant: string, actor: string, source: Dataset, name: string): Promise<Dataset> {
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  await db.batch([
    db
      .prepare(
        `INSERT INTO op_datasets (id, tenant_id, name, kind, status, currency, convention, source_name, line_count, period_from, period_to, entities, rejected, columns, parent_id, created_by, created_at, revision)
         SELECT ?, tenant_id, ?, kind, 'draft', currency, convention, source_name, line_count, period_from, period_to, entities, '[]', columns, id, ?, ?, 1 FROM op_datasets WHERE tenant_id = ? AND id = ?`
      )
      .bind(id, name, actor, now, tenant, source.id),
    db
      .prepare("INSERT INTO op_lines (tenant_id, dataset_id, entity, source, source_key, period, amount_minor, currency) SELECT tenant_id, ?, entity, source, source_key, period, amount_minor, currency FROM op_lines WHERE tenant_id = ? AND dataset_id = ?")
      .bind(id, tenant, source.id),
  ]);
  return (await getDataset(db, tenant, id))!;
}

export interface SummedLine {
  dataset_id: string;
  entity: string;
  source: string;
  source_key: string;
  period: string;
  currency: string;
  amount_minor: number;
}

/** Lines summed per dataset, entity, source account, month and currency: compact enough to fold in memory. */
export async function sumLines(db: D1Database, tenant: string, datasetIds: string[], filter: { from?: string; to?: string; entities?: string[] }): Promise<SummedLine[]> {
  if (!datasetIds.length) return [];
  await ensureSchema(db);
  const where = ["tenant_id = ?", `dataset_id IN (${datasetIds.map(() => "?").join(", ")})`];
  const binds: unknown[] = [tenant, ...datasetIds];
  if (filter.from) {
    where.push("period >= ?");
    binds.push(filter.from);
  }
  if (filter.to) {
    where.push("period <= ?");
    binds.push(filter.to);
  }
  if (filter.entities?.length) {
    where.push(`entity IN (${filter.entities.map(() => "?").join(", ")})`);
    binds.push(...filter.entities);
  }
  const { results } = await db
    .prepare(`SELECT dataset_id, entity, MIN(source) AS source, source_key, period, currency, SUM(amount_minor) AS amount_minor FROM op_lines WHERE ${where.join(" AND ")} GROUP BY dataset_id, entity, source_key, period, currency`)
    .bind(...binds)
    .all<SummedLine>();
  return (results ?? []).map((r) => ({ ...r, amount_minor: Number(r.amount_minor) }));
}

export async function distinctSources(db: D1Database, tenant: string): Promise<Array<{ source_key: string; source: string; lines: number; amount_minor: number }>> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT source_key, MIN(source) AS source, COUNT(*) AS lines, SUM(ABS(amount_minor)) AS amount_minor FROM op_lines WHERE tenant_id = ? GROUP BY source_key")
    .bind(tenant)
    .all<{ source_key: string; source: string; lines: number; amount_minor: number }>();
  return results ?? [];
}

// ---------------------------------------------------------------- cases (ops, change, raid, data)

export type CaseModule = "ops" | "change" | "raid" | "data";

export interface CaseRecord<D = Record<string, unknown>> {
  id: string;
  module: CaseModule;
  kind: string;
  state: string;
  title: string;
  owner: string | null;
  due: string | null;
  priority: string | null;
  data: D;
  created_by: string;
  created_at: string;
  updated_at: string;
  revision: number;
}

type CaseRow = Omit<CaseRecord, "data"> & { data: string };
const toCase = <D>(r: CaseRow): CaseRecord<D> => ({ ...r, data: JSON.parse(r.data) as D });

export async function createCase<D>(db: D1Database, tenant: string, actor: string, input: Pick<CaseRecord<D>, "module" | "kind" | "state" | "title" | "owner" | "due" | "priority" | "data">): Promise<CaseRecord<D>> {
  await ensureSchema(db);
  const id = `${input.module.toUpperCase()}-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  await db
    .prepare("INSERT INTO op_cases (id, tenant_id, module, kind, state, title, owner, due, priority, data, created_by, created_at, updated_at, revision) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)")
    .bind(id, tenant, input.module, input.kind, input.state, input.title.slice(0, 200), input.owner, input.due, input.priority, JSON.stringify(input.data), actor, now, now)
    .run();
  return (await getCase<D>(db, tenant, id))!;
}

export async function getCase<D = Record<string, unknown>>(db: D1Database, tenant: string, id: string): Promise<CaseRecord<D> | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM op_cases WHERE tenant_id = ? AND id = ?").bind(tenant, id).first<CaseRow>();
  return row ? toCase<D>(row) : null;
}

export async function listCases(db: D1Database, tenant: string, filter: { module?: string; kind?: string[]; state?: string; open?: boolean; limit?: number }): Promise<CaseRecord[]> {
  await ensureSchema(db);
  const where = ["tenant_id = ?"];
  const binds: unknown[] = [tenant];
  if (filter.module) {
    where.push("module = ?");
    binds.push(filter.module);
  }
  if (filter.kind?.length) {
    where.push(`kind IN (${filter.kind.map(() => "?").join(",")})`);
    binds.push(...filter.kind);
  }
  if (filter.state) {
    where.push("state = ?");
    binds.push(filter.state);
  }
  if (filter.open) where.push("state NOT IN ('closed', 'cancelled', 'done', 'rejected', 'superseded', 'accepted', 'recorded')");
  const limit = Math.max(1, Math.min(500, filter.limit ?? 200));
  const { results } = await db.prepare(`SELECT * FROM op_cases WHERE ${where.join(" AND ")} ORDER BY updated_at DESC LIMIT ${limit}`).bind(...binds).all<CaseRow>();
  return (results ?? []).map((r) => toCase(r));
}

/** Optimistic concurrency: the write only lands if nobody else changed the case since it was read. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function saveCase(db: D1Database, tenant: string, current: CaseRecord<any>, patch: Partial<Pick<CaseRecord<unknown>, "state" | "title" | "owner" | "due" | "priority" | "data">>): Promise<CaseRecord> {
  const next = { ...current, ...patch };
  const res = await db
    .prepare("UPDATE op_cases SET state = ?, title = ?, owner = ?, due = ?, priority = ?, data = ?, updated_at = ?, revision = revision + 1 WHERE tenant_id = ? AND id = ? AND revision = ?")
    .bind(next.state, next.title.slice(0, 200), next.owner, next.due, next.priority, JSON.stringify(next.data), new Date().toISOString(), tenant, current.id, current.revision)
    .run();
  if (!res.meta.changes) throw new StoreError("Someone else changed this item. Reload and try again.", 409);
  return (await getCase(db, tenant, current.id))!;
}

export async function recordTask(db: D1Database, tenant: string, caseId: string, dedupeKey: string, data: unknown): Promise<{ id: string; created: boolean }> {
  await ensureSchema(db);
  const id = crypto.randomUUID();
  const res = await db
    .prepare("INSERT INTO op_tasks (id, tenant_id, case_id, dedupe_key, data, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (dedupe_key) DO NOTHING")
    .bind(id, tenant, caseId, dedupeKey, JSON.stringify(data), new Date().toISOString())
    .run();
  if (res.meta.changes) return { id, created: true };
  const existing = await db.prepare("SELECT id FROM op_tasks WHERE tenant_id = ? AND dedupe_key = ?").bind(tenant, dedupeKey).first<{ id: string }>();
  return { id: existing?.id ?? id, created: false };
}

export async function listTasks(db: D1Database, tenant: string, limit = 100): Promise<Array<{ id: string; case_id: string; data: unknown; created_at: string }>> {
  await ensureSchema(db);
  const { results } = await db.prepare(`SELECT id, case_id, data, created_at FROM op_tasks WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ${Math.min(500, limit)}`).bind(tenant).all<{ id: string; case_id: string; data: string; created_at: string }>();
  return (results ?? []).map((r) => ({ ...r, data: JSON.parse(r.data) }));
}

// ---------------------------------------------------------------- data sources and profiles

export interface Source {
  id: string;
  name: string;
  owner: string | null;
  expectations: Record<string, unknown>;
  last_profile: unknown;
  last_result: unknown;
  last_loaded_at: string | null;
  created_at: string;
}

type SourceRow = Omit<Source, "expectations" | "last_profile" | "last_result"> & { expectations: string; last_profile: string | null; last_result: string | null };
const toSource = (r: SourceRow): Source => ({ ...r, expectations: JSON.parse(r.expectations), last_profile: r.last_profile ? JSON.parse(r.last_profile) : null, last_result: r.last_result ? JSON.parse(r.last_result) : null });

export async function listSources(db: D1Database, tenant: string): Promise<Source[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM op_sources WHERE tenant_id = ? ORDER BY name").bind(tenant).all<SourceRow>();
  return (results ?? []).map(toSource);
}

export async function getSource(db: D1Database, tenant: string, id: string): Promise<Source | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM op_sources WHERE tenant_id = ? AND id = ?").bind(tenant, id).first<SourceRow>();
  return row ? toSource(row) : null;
}

export async function createSource(db: D1Database, tenant: string, input: { name: string; owner: string | null; expectations: Record<string, unknown> }): Promise<Source> {
  await ensureSchema(db);
  const id = crypto.randomUUID();
  await db
    .prepare("INSERT INTO op_sources (id, tenant_id, name, owner, expectations, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, tenant, input.name.slice(0, 120), input.owner, JSON.stringify(input.expectations), new Date().toISOString())
    .run();
  return (await getSource(db, tenant, id))!;
}

export async function updateSource(db: D1Database, tenant: string, id: string, patch: { name?: string; owner?: string | null; expectations?: Record<string, unknown> }): Promise<Source> {
  const s = await getSource(db, tenant, id);
  if (!s) throw new StoreError("No such data source.", 404);
  await db
    .prepare("UPDATE op_sources SET name = ?, owner = ?, expectations = ? WHERE tenant_id = ? AND id = ?")
    .bind((patch.name ?? s.name).slice(0, 120), patch.owner === undefined ? s.owner : patch.owner, JSON.stringify(patch.expectations ?? s.expectations), tenant, id)
    .run();
  return (await getSource(db, tenant, id))!;
}

export async function recordProfile(db: D1Database, tenant: string, sourceId: string, profile: unknown, result: unknown): Promise<void> {
  const now = new Date().toISOString();
  await db.batch([
    db.prepare("INSERT INTO op_profiles (id, tenant_id, source_id, at, profile, result) VALUES (?, ?, ?, ?, ?, ?)").bind(crypto.randomUUID(), tenant, sourceId, now, JSON.stringify(profile), JSON.stringify(result)),
    db.prepare("UPDATE op_sources SET last_profile = ?, last_result = ?, last_loaded_at = ? WHERE tenant_id = ? AND id = ?").bind(JSON.stringify(profile), JSON.stringify(result), now, tenant, sourceId),
  ]);
}

export async function profileHistory(db: D1Database, tenant: string, sourceId: string): Promise<Array<{ at: string; result: unknown }>> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT at, result FROM op_profiles WHERE tenant_id = ? AND source_id = ? ORDER BY at DESC LIMIT 30").bind(tenant, sourceId).all<{ at: string; result: string }>();
  return (results ?? []).map((r) => ({ at: r.at, result: JSON.parse(r.result) }));
}
