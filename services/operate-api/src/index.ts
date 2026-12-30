/**
 * operate-api: Basyrix Operate (operate.basyrix.com). Finance planning and reporting, operations
 * casework, change control, RAID and data quality, on one governed lifecycle: every write is
 * tenant-scoped and audited, approvals need a second person, and prepared work is proposal-only.
 */
import { Hono, type Context } from "hono";
import { authenticate, requireSurfaceAccess, type Action, type AuthContext } from "../../shared/auth";
import type { Env } from "./env";
import {
  DEFAULT_DRIVERS,
  MAPPING_THRESHOLD,
  PL_TYPES,
  addMonths,
  budgetVsActual,
  forecast,
  parseLedger,
  profitAndLoss,
  suggestMapping,
  type Account,
  type AccountType,
  type Drivers,
  type ParsedLine,
} from "./fpa";
import { assessChange, collisions, readiness, freezeConflict, transitionChange, TransitionError, type ChangeData, type ChangeState, type ChangeType } from "./change";
import { assessRaid, initialState, transitionRaid, type RaidData, type RaidKind, type RaidState } from "./raid";
import { assessQuality, profileTable, type Expectations, type Profile } from "./dataq";
import { SYSTEMS, normalise, type HrSystem } from "./connectors";
import { planHrisImport, planHrisTable } from "./hris";
import { PACKS, PACK_BY_ID, coerceFacts, evaluatePack, prepareCase, reviewCase, type Evidence, type OpsCaseData, type OpsState } from "./packs";
import { parseCsv } from "./csv";
import {
  StoreError,
  audit,
  cloneDataset,
  createCase,
  createDataset,
  createSource,
  deleteDataset,
  getCase,
  getDataset,
  getSettings,
  getSource,
  listAccounts,
  listAudit,
  listCases,
  listDatasets,
  listFx,
  listSources,
  listTasks,
  profileHistory,
  recordProfile,
  recordTask,
  saveAccounts,
  saveCase,
  saveSettings,
  sourceKey,
  supersedeOthers,
  updateDatasetStatus,
  updateSource,
  upsertFx,
  upsertMappings,
  listMappings,
  type CaseRecord,
  type DatasetKind,
  type Settings,
} from "./store";
import { activeActuals, approvedBudget, computeInsights, loadView, mappingQueue } from "./reports";
import { rateLimit } from "../../shared/rate-limit";

type Ctx = Context<{ Bindings: Env; Variables: { auth: AuthContext } }>;
const app = new Hono<{ Bindings: Env; Variables: { auth: AuthContext } }>();
app.use("*", rateLimit());

const MAX_CSV_BYTES = 8 * 1024 * 1024;
const MAX_LINES = 250_000;

app.get("/health", (c) => c.json({ service: "operate-api", status: "ok" }));

app.use("/operate/*", async (c, next) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  const denied = requireSurfaceAccess(c, auth, "operate", "read");
  if (denied) return denied;
  c.set("auth", auth);
  await next();
});

app.onError((err, c) => {
  if (err instanceof StoreError) return c.json({ detail: err.message }, err.status);
  if (err instanceof TransitionError) return c.json({ detail: err.message }, err.status as 403 | 409 | 422);
  if (err instanceof SyntaxError) return c.json({ detail: "The request body is not valid JSON." }, 400);
  console.error("operate-api", err);
  return c.json({ detail: "Something went wrong on our side." }, 500);
});

const tenant = (c: Ctx) => c.get("auth").tenant_id;
const actor = (c: Ctx) => c.get("auth").subject;
const db = (c: Ctx) => c.env.OPERATE_DB;
const can = (c: Ctx, need: Action) => requireSurfaceAccess(c, c.get("auth"), "operate", need) === null;
const need = (c: Ctx, action: Action) => requireSurfaceAccess(c, c.get("auth"), "operate", action);
const nowIso = () => new Date().toISOString();
const PERIOD = /^\d{4}-(0[1-9]|1[0-2])$/;
const text = (v: unknown, max = 500) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const optText = (v: unknown, max = 500) => (typeof v === "string" && v.trim() ? v.trim().slice(0, max) : null);

async function body(c: Ctx): Promise<Record<string, unknown>> {
  const len = Number(c.req.header("content-length") ?? 0);
  if (len > MAX_CSV_BYTES + 64 * 1024) throw new StoreError("That file is over 8 MB. Split it by period or entity and load each part.", 422);
  const parsed = await c.req.json();
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new StoreError("Expected a JSON object.", 400);
  return parsed as Record<string, unknown>;
}

// ===================================================================== overview

app.get("/operate/overview", async (c) => {
  const t = tenant(c);
  const [cases, sources, datasets, tasks, settings] = await Promise.all([listCases(db(c), t, { open: true, limit: 500 }), listSources(db(c), t), listDatasets(db(c), t), listTasks(db(c), t, 10), getSettings(db(c), t)]);
  const now = nowIso();
  const counts = (module: string) => {
    const by: Record<string, number> = {};
    for (const k of cases.filter((x) => x.module === module)) by[k.state] = (by[k.state] ?? 0) + 1;
    return by;
  };
  const raid = cases.filter((x) => x.module === "raid").map((x) => ({ ...x, assessment: assessRaid(x.kind as RaidKind, x.state as RaidState, x.data as unknown as RaidData, now) }));
  const { insights } = await computeInsights(db(c), t, now);
  const waiting = [
    ...cases.filter((x) => x.module === "ops" && (x.state === "ready-for-approval" || x.state === "review-required")),
    ...cases.filter((x) => x.module === "change" && x.state === "awaiting-approval"),
    ...datasets.filter((d) => d.status === "submitted").map((d) => ({ id: d.id, module: "fpa", kind: d.kind, state: "submitted", title: d.name, updated_at: d.submitted_at })),
  ];
  return c.json({
    company: settings.company_name,
    currency: settings.group_currency,
    awaiting_approval: waiting.slice(0, 20),
    ops: counts("ops"),
    change: counts("change"),
    raid: { open: raid.length, red: raid.filter((r) => r.assessment.rag === "red").length, escalations: raid.filter((r) => r.assessment.escalate.length).map((r) => ({ id: r.id, title: r.title, kind: r.kind, escalate: r.assessment.escalate })).slice(0, 10) },
    data: { sources: sources.length, failing: sources.filter((s) => (s.last_result as { status?: string } | null)?.status === "fail").map((s) => ({ id: s.id, name: s.name })), open_cases: cases.filter((x) => x.module === "data").length },
    fpa: { datasets: datasets.length, insights: insights.slice(0, 6) },
    upcoming_changes: cases
      .filter((x) => x.module === "change" && ["approved", "awaiting-approval"].includes(x.state))
      .map((x) => ({ id: x.id, title: x.title, state: x.state, window_start: (x.data as unknown as ChangeData).window_start ?? null, system: (x.data as unknown as ChangeData).system }))
      .sort((a, b) => String(a.window_start).localeCompare(String(b.window_start)))
      .slice(0, 8),
    recent_tasks: tasks,
    can: { write: can(c, "write"), approve: can(c, "approve"), execute: can(c, "execute") },
    you: actor(c),
  });
});

// ===================================================================== settings, audit, tasks

app.get("/operate/settings", async (c) => c.json(await getSettings(db(c), tenant(c))));

app.put("/operate/settings", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const current = await getSettings(db(c), tenant(c));
  const next: Settings = { ...current };
  if (b.group_currency !== undefined) {
    const ccy = text(b.group_currency, 3).toUpperCase();
    if (!/^[A-Z]{3}$/.test(ccy)) return c.json({ detail: "Group currency must be a 3-letter code such as GBP." }, 422);
    next.group_currency = ccy;
  }
  if (b.company_name !== undefined) next.company_name = text(b.company_name, 120);
  if (b.variance_abs_minor !== undefined) {
    const v = Number(b.variance_abs_minor);
    if (!Number.isSafeInteger(v) || v < 0) return c.json({ detail: "Materiality amount must be a whole number of pence or cents." }, 422);
    next.variance_abs_minor = v;
  }
  if (b.variance_pct !== undefined) {
    const v = Number(b.variance_pct);
    if (!Number.isFinite(v) || v < 0 || v > 100) return c.json({ detail: "Materiality percent must be between 0 and 100." }, 422);
    next.variance_pct = v;
  }
  if (b.freezes !== undefined) {
    if (!Array.isArray(b.freezes)) return c.json({ detail: "freezes must be a list." }, 422);
    const freezes = b.freezes.slice(0, 50).map((f: Record<string, unknown>) => ({ name: text(f?.name, 80), start: text(f?.start, 40), end: text(f?.end, 40) }));
    if (freezes.some((f) => !f.name || !Number.isFinite(Date.parse(f.start)) || !Number.isFinite(Date.parse(f.end)) || Date.parse(f.end) <= Date.parse(f.start))) {
      return c.json({ detail: "Each freeze needs a name, a start and an end after the start." }, 422);
    }
    next.freezes = freezes;
  }
  await saveSettings(db(c), tenant(c), next);
  await audit(db(c), tenant(c), actor(c), "settings", tenant(c), "settings updated", { before: current, after: next });
  return c.json(next);
});

app.get("/operate/audit", async (c) =>
  c.json(await listAudit(db(c), tenant(c), { entity_type: c.req.query("entity_type"), entity_id: c.req.query("entity_id"), limit: Number(c.req.query("limit") ?? 100) }))
);

app.get("/operate/tasks", async (c) => c.json(await listTasks(db(c), tenant(c))));

// ===================================================================== FP&A

const KINDS: DatasetKind[] = ["actual", "budget", "forecast"];

function parseUpload(b: Record<string, unknown>, settings: Settings) {
  const csv = typeof b.csv === "string" ? b.csv : "";
  if (!csv.trim()) throw new StoreError("Paste or choose a CSV export.", 422);
  if (csv.length > MAX_CSV_BYTES) throw new StoreError("That file is over 8 MB. Split it by period or entity and load each part.", 422);
  const entity = text(b.entity, 60) || "Main";
  const currency = (text(b.currency, 3) || settings.group_currency).toUpperCase();
  if (!/^[A-Z]{3}$/.test(currency)) throw new StoreError("Currency must be a 3-letter code.", 422);
  const period = optText(b.period, 7);
  if (period && !PERIOD.test(period)) throw new StoreError("Period must look like 2026-09.", 422);
  const parsed = parseLedger(csv, { entity, currency, period: period ?? undefined });
  if (parsed.lines.length > MAX_LINES) throw new StoreError(`That file has ${parsed.lines.length.toLocaleString("en-GB")} lines; the limit per load is ${MAX_LINES.toLocaleString("en-GB")}.`, 422);
  return parsed;
}

async function suggestionsFor(c: Ctx, lines: ParsedLine[]) {
  const [accounts, mappings] = await Promise.all([listAccounts(db(c), tenant(c)), listMappings(db(c), tenant(c))]);
  const existing = new Map(mappings.map((m) => [m.source_key, m]));
  const learned = new Map(mappings.filter((m) => m.code && m.method === "manual").map((m) => [m.source_key, m.code!]));
  const sources = new Map<string, { source: string; amount: number; lines: number }>();
  for (const l of lines) {
    const k = sourceKey(l.source_account);
    const s = sources.get(k) ?? { source: l.source_account, amount: 0, lines: 0 };
    s.amount += Math.abs(l.amount_minor);
    s.lines++;
    sources.set(k, s);
  }
  return [...sources.entries()].map(([key, s]) => {
    const known = existing.get(key);
    if (known?.code) return { source_key: key, source: s.source, lines: s.lines, amount_minor: s.amount, code: known.code, method: known.method, confidence: known.confidence, is_new: false };
    const sug = suggestMapping(s.source, accounts, learned);
    return { source_key: key, source: s.source, lines: s.lines, amount_minor: s.amount, code: sug.confidence >= MAPPING_THRESHOLD ? sug.code : null, suggested: sug.code, method: sug.method, confidence: sug.confidence, is_new: !known };
  });
}

/** Dry run: what a file would load as, before anything is saved. */
app.post("/operate/fpa/preview", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const parsed = parseUpload(b, await getSettings(db(c), tenant(c)));
  const mapping = await suggestionsFor(c, parsed.lines);
  const periods = [...new Set(parsed.lines.map((l) => l.period))].sort();
  return c.json({
    columns: parsed.columns,
    convention: parsed.convention,
    period_columns: parsed.period_columns,
    lines: parsed.lines.length,
    periods,
    entities: [...new Set(parsed.lines.map((l) => l.entity))],
    currencies: [...new Set(parsed.lines.map((l) => l.currency))],
    rejected: parsed.rejected.slice(0, 50),
    rejected_count: parsed.rejected.length,
    mapping: mapping.sort((a, b2) => Number(!!a.code) - Number(!!b2.code) || b2.amount_minor - a.amount_minor).slice(0, 200),
    unmapped: mapping.filter((m) => !m.code).length,
    sample: parsed.lines.slice(0, 8),
  });
});

app.post("/operate/fpa/datasets", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const kind = (text(b.kind, 10) || "actual") as DatasetKind;
  if (!KINDS.includes(kind)) return c.json({ detail: "kind must be actual, budget or forecast." }, 422);
  const settings = await getSettings(db(c), tenant(c));
  const parsed = parseUpload(b, settings);
  if (!parsed.lines.length) return c.json({ detail: "No lines could be read from that file.", rejected: parsed.rejected.slice(0, 50) }, 422);
  const mapping = await suggestionsFor(c, parsed.lines);
  // New accounts the system is confident about are mapped now; the rest are recorded with their
  // suggestion and stay in Unmapped until someone confirms. Nothing is dropped either way.
  await upsertMappings(
    db(c),
    tenant(c),
    mapping.filter((m) => m.is_new || !m.code).map((m) => ({ source_key: m.source_key, source: m.source, code: m.code, method: m.code ? `auto:${m.method}` : "pending", confidence: m.confidence, suggested: "suggested" in m ? (m.suggested ?? null) : null, updated_by: actor(c) })),
    { keepManual: true }
  );
  const name = text(b.name, 120) || `${kind === "actual" ? "Actuals" : kind === "budget" ? "Budget" : "Forecast"} ${new Date().toISOString().slice(0, 10)}`;
  const { dataset, replaced } = await createDataset(db(c), tenant(c), actor(c), {
    name,
    kind,
    currency: parsed.lines[0].currency,
    source_name: optText(b.source_name, 200),
    convention: parsed.convention,
    lines: parsed.lines,
    rejected: parsed.rejected,
    columns: parsed.columns,
  });
  await audit(db(c), tenant(c), actor(c), "dataset", dataset.id, "loaded", { name, kind, lines: dataset.line_count, rejected: parsed.rejected.length, replaced: replaced.length, source: dataset.source_name });
  return c.json({ dataset, replaced, unmapped: mapping.filter((m) => !m.code).length, rejected: parsed.rejected.slice(0, 50) }, 201);
});

app.get("/operate/fpa/datasets", async (c) => c.json(await listDatasets(db(c), tenant(c))));

app.get("/operate/fpa/datasets/:id", async (c) => {
  const d = await getDataset(db(c), tenant(c), c.req.param("id"));
  if (!d) return c.json({ detail: "No such dataset." }, 404);
  return c.json({ ...d, history: await listAudit(db(c), tenant(c), { entity_type: "dataset", entity_id: d.id }) });
});

app.delete("/operate/fpa/datasets/:id", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const d = await getDataset(db(c), tenant(c), c.req.param("id"));
  if (!d) return c.json({ detail: "No such dataset." }, 404);
  if (d.status !== "draft") return c.json({ detail: `A ${d.status} version is part of the record and cannot be deleted.` }, 409);
  await deleteDataset(db(c), tenant(c), d.id);
  await audit(db(c), tenant(c), actor(c), "dataset", d.id, "deleted", { name: d.name });
  return c.json({ deleted: true });
});

/**
 * Version workflow: draft, submitted, approved, locked. The approver must be someone other than
 * whoever loaded or submitted it. A locked version never changes; clone it to work on a copy.
 */
app.post("/operate/fpa/datasets/:id/:step{submit|approve|reject|lock|clone}", async (c) => {
  const step = c.req.param("step");
  const denied = need(c, step === "approve" || step === "reject" || step === "lock" ? "approve" : "write");
  if (denied) return denied;
  const b = await body(c).catch(() => ({}) as Record<string, unknown>);
  const d = await getDataset(db(c), tenant(c), c.req.param("id"));
  if (!d) return c.json({ detail: "No such dataset." }, 404);
  const me = actor(c);
  const now = nowIso();
  let next = d;
  if (step === "submit") {
    if (d.status !== "draft") return c.json({ detail: `Only a draft can be submitted; this one is ${d.status}.` }, 409);
    next = await updateDatasetStatus(db(c), tenant(c), d.id, d.revision, { status: "submitted", submitted_by: me, submitted_at: now });
  } else if (step === "approve" || step === "reject") {
    if (d.status !== "submitted") return c.json({ detail: "Only a submitted version can be approved or sent back." }, 409);
    if (me === d.created_by || me === d.submitted_by) return c.json({ detail: "You loaded or submitted this version, so someone else must approve it." }, 403);
    const reason = text(b.reason, 1000);
    if (step === "reject" && !reason) return c.json({ detail: "Say what needs to change." }, 422);
    next = await updateDatasetStatus(db(c), tenant(c), d.id, d.revision, step === "approve" ? { status: "approved", approved_by: me, approved_at: now } : { status: "draft", submitted_by: null, submitted_at: null });
    if (step === "approve" && d.kind !== "actual") await supersedeOthers(db(c), tenant(c), d.kind, d.id);
    await audit(db(c), tenant(c), me, "dataset", d.id, step === "approve" ? "approved" : "sent back", { reason });
    return c.json(next);
  } else if (step === "lock") {
    if (d.status !== "approved") return c.json({ detail: "Approve a version before locking it." }, 409);
    next = await updateDatasetStatus(db(c), tenant(c), d.id, d.revision, { status: "locked", locked_by: me, locked_at: now });
  } else {
    const name = text(b.name, 120) || `${d.name} (copy)`;
    next = await cloneDataset(db(c), tenant(c), me, d, name);
    await audit(db(c), tenant(c), me, "dataset", next.id, "cloned", { from: d.id, name });
    return c.json(next, 201);
  }
  await audit(db(c), tenant(c), me, "dataset", d.id, step === "submit" ? "submitted" : "locked", {});
  return c.json(next);
});

const ACCOUNT_TYPES: AccountType[] = ["revenue", "cogs", "opex", "da", "other_income", "other_expense", "tax", "cash", "asset", "liability", "equity"];

app.get("/operate/fpa/accounts", async (c) => c.json(await listAccounts(db(c), tenant(c))));

app.put("/operate/fpa/accounts", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  if (!Array.isArray(b.accounts) || !b.accounts.length || b.accounts.length > 2000) return c.json({ detail: "Send between 1 and 2,000 accounts." }, 422);
  const seen = new Set<string>();
  const accounts: Account[] = [];
  for (const raw of b.accounts as Array<Record<string, unknown>>) {
    const code = text(raw?.code, 20);
    const name = text(raw?.name, 120);
    const type = text(raw?.type, 20) as AccountType;
    if (!code || !name || !ACCOUNT_TYPES.includes(type)) return c.json({ detail: `Each account needs a code, a name and a type (${ACCOUNT_TYPES.join(", ")}).` }, 422);
    if (seen.has(code)) return c.json({ detail: `Account code ${code} appears twice.` }, 422);
    seen.add(code);
    accounts.push({ code, name, type, group: optText(raw.group, 60) ?? undefined, intercompany: raw.intercompany === true });
  }
  await saveAccounts(db(c), tenant(c), accounts);
  await audit(db(c), tenant(c), actor(c), "accounts", tenant(c), "chart of accounts saved", { count: accounts.length });
  return c.json(accounts);
});

app.get("/operate/fpa/mappings", async (c) => c.json(await mappingQueue(db(c), tenant(c))));

app.put("/operate/fpa/mappings", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  if (!Array.isArray(b.mappings) || b.mappings.length > 2000) return c.json({ detail: "Send a list of mappings." }, 422);
  const accounts = new Set((await listAccounts(db(c), tenant(c))).map((a) => a.code));
  const queue = new Map((await mappingQueue(db(c), tenant(c))).map((q) => [q.source_key, q]));
  const rows = [];
  for (const m of b.mappings as Array<Record<string, unknown>>) {
    const key = sourceKey(text(m?.source_key ?? m?.source, 300));
    const code = m?.code === null ? null : text(m?.code, 20);
    if (!key) return c.json({ detail: "Each mapping needs the source account." }, 422);
    if (code && !accounts.has(code)) return c.json({ detail: `Account ${code} is not in the chart of accounts.` }, 422);
    rows.push({ source_key: key, source: queue.get(key)?.source ?? text(m?.source ?? m?.source_key, 300), code: code || null, method: "manual", confidence: 1, suggested: null, updated_by: actor(c) });
  }
  await upsertMappings(db(c), tenant(c), rows, { keepManual: false });
  await audit(db(c), tenant(c), actor(c), "mappings", tenant(c), "mapped", { count: rows.length, sample: rows.slice(0, 20).map((r) => `${r.source} -> ${r.code ?? "unmapped"}`) });
  return c.json(await mappingQueue(db(c), tenant(c)));
});

app.get("/operate/fpa/fx", async (c) => c.json(await listFx(db(c), tenant(c))));

app.put("/operate/fpa/fx", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  if (!Array.isArray(b.rates) || b.rates.length > 5000) return c.json({ detail: "Send a list of rates." }, 422);
  const rates = (b.rates as Array<Record<string, unknown>>).map((r) => ({ currency: text(r?.currency, 3).toUpperCase(), period: text(r?.period, 7), rate: Number(r?.rate) }));
  if (rates.some((r) => !/^[A-Z]{3}$/.test(r.currency) || !PERIOD.test(r.period) || !(r.rate > 0) || r.rate > 1e6)) return c.json({ detail: "Each rate needs a currency, a period like 2026-09 and a positive rate." }, 422);
  await upsertFx(db(c), tenant(c), rates);
  await audit(db(c), tenant(c), actor(c), "fx", tenant(c), "rates saved", { count: rates.length });
  return c.json(await listFx(db(c), tenant(c)));
});

function rangeQuery(c: Ctx) {
  const from = c.req.query("from");
  const to = c.req.query("to");
  if ((from && !PERIOD.test(from)) || (to && !PERIOD.test(to))) throw new StoreError("Periods look like 2026-09.", 422);
  const entities = (c.req.query("entities") ?? "").split(",").map((e) => e.trim()).filter(Boolean);
  const consolidated = c.req.query("consolidated");
  return { from, to, entities: entities.length ? entities : undefined, consolidated: consolidated === undefined ? undefined : consolidated !== "false" };
}

app.get("/operate/fpa/statement", async (c) => {
  const all = await listDatasets(db(c), tenant(c));
  const datasetId = c.req.query("dataset");
  const chosen = datasetId ? all.filter((d) => d.id === datasetId) : activeActuals(all);
  if (datasetId && !chosen.length) return c.json({ detail: "No such dataset." }, 404);
  const view = await loadView(db(c), tenant(c), { datasets: chosen, ...rangeQuery(c) });
  const { buckets: _b, ...rest } = view;
  return c.json({ ...rest, currency: (await getSettings(db(c), tenant(c))).group_currency });
});

app.get("/operate/fpa/variance", async (c) => {
  const all = await listDatasets(db(c), tenant(c));
  const budgetId = c.req.query("budget");
  const budget = budgetId ? all.find((d) => d.id === budgetId && d.kind !== "actual") : approvedBudget(all);
  if (!budget) return c.json({ detail: "There is no approved budget yet. Load one, submit it and have it approved, or pick a draft to compare against." }, 404);
  const q = rangeQuery(c);
  const actual = await loadView(db(c), tenant(c), { datasets: activeActuals(all), ...q });
  const periods = q.from || q.to ? actual.periods : actual.periods.filter((p) => p.slice(0, 4) === (actual.periods[actual.periods.length - 1] ?? "").slice(0, 4));
  const bv = await loadView(db(c), tenant(c), { datasets: [budget], from: periods[0], to: periods[periods.length - 1], entities: q.entities, consolidated: q.consolidated });
  const actualRows = profitAndLoss(actual.buckets, periods);
  const budgetRows = profitAndLoss(bv.buckets, periods);
  return c.json({ budget: { id: budget.id, name: budget.name, status: budget.status }, periods, rows: budgetVsActual(actualRows, budgetRows, periods), currency: (await getSettings(db(c), tenant(c))).group_currency });
});

app.get("/operate/fpa/insights", async (c) => c.json((await computeInsights(db(c), tenant(c), nowIso())).insights));

function readDrivers(raw: unknown): Drivers {
  const d = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const num = (v: unknown, lo: number, hi: number, fallback: number) => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : fallback;
  };
  return {
    revenue_growth_pct: num(d.revenue_growth_pct, -50, 100, 0),
    cogs_pct_of_revenue: d.cogs_pct_of_revenue === null || d.cogs_pct_of_revenue === undefined || d.cogs_pct_of_revenue === "" ? null : num(d.cogs_pct_of_revenue, 0, 200, 0),
    opex_growth_pct: num(d.opex_growth_pct, -50, 100, 0),
    hires: Array.isArray(d.hires)
      ? d.hires.slice(0, 50).flatMap((h: Record<string, unknown>) => (PERIOD.test(String(h?.from)) && Number(h?.count) > 0 && Number(h?.monthly_cost_minor) > 0 ? [{ from: String(h.from), count: Math.min(1000, Math.round(Number(h.count))), monthly_cost_minor: Math.round(Number(h.monthly_cost_minor)) }] : []))
      : [],
    one_offs: Array.isArray(d.one_offs)
      ? d.one_offs.slice(0, 100).flatMap((o: Record<string, unknown>) => (PERIOD.test(String(o?.period)) && typeof o?.code === "string" && Number.isSafeInteger(Number(o?.amount_minor)) ? [{ code: o.code, period: String(o.period), amount_minor: Number(o.amount_minor) }] : []))
      : [],
  };
}

/** Driver-based forecast from the run rate of recent actuals. Optionally saved as a draft forecast version. */
app.post("/operate/fpa/forecast", async (c) => {
  const b = await body(c);
  const save = optText(b.save_as, 120);
  if (save) {
    const denied = need(c, "write");
    if (denied) return denied;
  }
  const all = await listDatasets(db(c), tenant(c));
  const settings = await getSettings(db(c), tenant(c));
  const actual = await loadView(db(c), tenant(c), { datasets: activeActuals(all), settings });
  if (!actual.periods.length) return c.json({ detail: "Load some actuals first: the forecast starts from their run rate." }, 422);
  const baseMonths = Math.max(1, Math.min(12, Number(b.base_months) || 3));
  const base = actual.periods.slice(-baseMonths);
  const start = typeof b.start === "string" && PERIOD.test(b.start) ? b.start : addMonths(actual.periods[actual.periods.length - 1], 1);
  const months = Math.max(1, Math.min(36, Number(b.months) || 12));
  const drivers = readDrivers(b.drivers ?? DEFAULT_DRIVERS);
  const buckets = forecast(actual.buckets, base, start, months, drivers);
  const periods = Array.from({ length: months }, (_, i) => addMonths(start, i));
  const rows = profitAndLoss(buckets, periods);
  let saved = null;
  if (save) {
    const accounts = new Map((await listAccounts(db(c), tenant(c))).map((a) => [a.code, a]));
    const lines: ParsedLine[] = buckets.flatMap((bk) =>
      Object.entries(bk.values)
        .filter(([, v]) => v !== 0)
        .map(([period, v]) => ({ entity: "Group", source_account: `${bk.code} ${accounts.get(bk.code)?.name ?? bk.name}`, period, amount_minor: v, currency: settings.group_currency }))
    );
    await upsertMappings(db(c), tenant(c), [...new Map(lines.map((l) => [sourceKey(l.source_account), l])).values()].map((l) => ({ source_key: sourceKey(l.source_account), source: l.source_account, code: l.source_account.split(" ")[0], method: "auto:code", confidence: 0.95, suggested: null, updated_by: actor(c) })), { keepManual: true });
    saved = (await createDataset(db(c), tenant(c), actor(c), { name: save, kind: "forecast", currency: settings.group_currency, source_name: "Driver forecast", convention: "natural", lines, rejected: [], columns: { drivers: JSON.stringify(drivers), base: base.join(",") } })).dataset;
    await audit(db(c), tenant(c), actor(c), "dataset", saved.id, "forecast saved", { drivers, base, start, months });
  }
  return c.json({ periods, base_periods: base, drivers, rows, saved, currency: settings.group_currency });
});

// ===================================================================== cases: ops packs, change, RAID, data

app.get("/operate/packs", (c) => c.json(PACKS.map(({ rules: _r, ...p }) => p)));

const MODULES = ["ops", "change", "raid", "data"] as const;
const CHANGE_TYPES: ChangeType[] = ["standard", "normal", "emergency"];
const RAID_KINDS: RaidKind[] = ["risk", "assumption", "issue", "decision", "dependency"];

function readChange(raw: Record<string, unknown>, prev?: ChangeData): ChangeData {
  const bool = (k: keyof ChangeData) => (raw[k] === undefined ? Boolean(prev?.[k]) : raw[k] === true || raw[k] === "true");
  const type = (text(raw.type, 20) || prev?.type || "normal") as ChangeType;
  if (!CHANGE_TYPES.includes(type)) throw new StoreError("Change type must be standard, normal or emergency.", 422);
  const when = (k: "window_start" | "window_end") => {
    const v = raw[k] === undefined ? prev?.[k] : optText(raw[k], 40) ?? undefined;
    if (v && !Number.isFinite(Date.parse(v))) throw new StoreError("Window times must be dates.", 422);
    return v ? new Date(v).toISOString() : undefined;
  };
  return {
    title: raw.title === undefined ? prev?.title ?? "" : text(raw.title, 200),
    description: raw.description === undefined ? prev?.description ?? "" : text(raw.description, 4000),
    type,
    system: raw.system === undefined ? prev?.system ?? "" : text(raw.system, 120),
    production: bool("production"),
    data_change: bool("data_change"),
    security_impact: bool("security_impact"),
    customer_facing: bool("customer_facing"),
    affected_users: raw.affected_users === undefined ? prev?.affected_users ?? 0 : Math.max(0, Math.min(1e9, Math.round(Number(raw.affected_users) || 0))),
    has_rollback_plan: bool("has_rollback_plan"),
    tested: bool("tested"),
    rollback_plan: raw.rollback_plan === undefined ? prev?.rollback_plan : text(raw.rollback_plan, 4000),
    test_evidence: raw.test_evidence === undefined ? prev?.test_evidence : text(raw.test_evidence, 2000),
    window_start: when("window_start"),
    window_end: when("window_end"),
    approvals: prev?.approvals ?? [],
    implemented_at: prev?.implemented_at,
    outcome_notes: prev?.outcome_notes,
    review_notes: prev?.review_notes,
    linked: Array.isArray(raw.linked) ? raw.linked.slice(0, 20).map((v) => text(v, 60)).filter(Boolean) : prev?.linked,
  };
}

function readRaid(raw: Record<string, unknown>, prev?: RaidData): RaidData {
  const score = (k: "likelihood" | "impact") => (raw[k] === undefined ? prev?.[k] : Math.max(1, Math.min(5, Math.round(Number(raw[k]) || 1))));
  const s = (k: keyof RaidData, max = 2000) => (raw[k] === undefined ? (prev?.[k] as string | undefined) : optText(raw[k], max) ?? undefined);
  const due = s("due", 40);
  if (due && !Number.isFinite(Date.parse(due))) throw new StoreError("Due must be a date.", 422);
  return {
    title: raw.title === undefined ? prev?.title ?? "" : text(raw.title, 200),
    description: raw.description === undefined ? prev?.description ?? "" : text(raw.description, 4000),
    owner: s("owner", 120),
    likelihood: score("likelihood"),
    impact: score("impact"),
    mitigation: s("mitigation", 4000),
    due,
    decision: s("decision", 4000),
    decided_by: s("decided_by", 120),
    options: Array.isArray(raw.options) ? raw.options.slice(0, 10).map((o) => text(o, 500)).filter(Boolean) : prev?.options,
    depends_on: s("depends_on", 500),
    validation: s("validation", 2000),
    programme: s("programme", 120),
    history: prev?.history ?? [],
  };
}

function readEvidence(raw: Record<string, unknown>, by: string): Evidence {
  const source = text(raw.source, 60);
  const record = text(raw.record_id, 128);
  const observed = optText(raw.observed_at, 40) ?? nowIso();
  const days = Math.max(1, Math.min(365, Number(raw.valid_days) || 30));
  const expires = optText(raw.expires_at, 40) ?? new Date(Date.parse(observed) + days * 86400000).toISOString();
  if (!source || !record) throw new StoreError("Evidence needs a source system and the record it came from.", 422);
  if (!Number.isFinite(Date.parse(observed)) || !Number.isFinite(Date.parse(expires)) || Date.parse(expires) <= Date.parse(observed)) throw new StoreError("Evidence dates are not valid.", 422);
  return { id: `ev-${crypto.randomUUID().slice(0, 8)}`, source, record_id: record, observed_at: new Date(observed).toISOString(), expires_at: new Date(expires).toISOString(), note: optText(raw.note, 1000) ?? undefined, added_by: by };
}

function describe(c: Ctx, k: CaseRecord, all: CaseRecord[], settings: Settings) {
  const now = nowIso();
  if (k.module === "change") {
    const d = k.data as unknown as ChangeData;
    return { risk: assessChange(d), missing: readiness(d), freeze: freezeConflict(d, settings.freezes), collisions: collisions({ id: k.id, data: d }, all.filter((o) => o.module === "change").map((o) => ({ id: o.id, state: o.state, data: o.data as unknown as ChangeData }))) };
  }
  if (k.module === "raid") return { assessment: assessRaid(k.kind as RaidKind, k.state as RaidState, k.data as unknown as RaidData, now) };
  if (k.module === "ops") {
    const pack = PACK_BY_ID.get(k.kind);
    return { pack: pack ? { id: pack.id, name: pack.name, domain: pack.domain, fields: pack.fields, action_label: pack.actionLabel } : null };
  }
  void c;
  return {};
}

app.get("/operate/cases", async (c) => {
  const module = c.req.query("module");
  if (module && !(MODULES as readonly string[]).includes(module)) return c.json({ detail: "Unknown module." }, 422);
  const all = await listCases(db(c), tenant(c), { module, state: c.req.query("state"), open: c.req.query("open") === "true", limit: Number(c.req.query("limit") ?? 200) });
  const settings = await getSettings(db(c), tenant(c));
  return c.json(all.map((k) => ({ ...k, ...describe(c, k, all, settings) })));
});

app.get("/operate/cases/:id", async (c) => {
  const k = await getCase(db(c), tenant(c), c.req.param("id"));
  if (!k) return c.json({ detail: "No such item." }, 404);
  const others = k.module === "change" ? await listCases(db(c), tenant(c), { module: "change", open: true }) : [];
  return c.json({ ...k, ...describe(c, k, others, await getSettings(db(c), tenant(c))), history: await listAudit(db(c), tenant(c), { entity_type: "case", entity_id: k.id }) });
});

// HR system import: joiner, mover and leaver cases from an HRIS export. Preview first, then commit.
// Cases already raised for the same person, kind and date are skipped, so re-importing is safe.
app.post("/operate/hris/import", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const csv = typeof b.csv === "string" ? b.csv : "";
  const system = typeof b.system === "string" ? b.system : "";
  if (system && !(SYSTEMS as readonly string[]).includes(system)) return c.json({ detail: `system must be one of: ${SYSTEMS.join(", ")}.` }, 422);
  if (!system && !csv.trim()) return c.json({ detail: "Paste or choose the HR system export (CSV)." }, 422);
  if (system && (b.payload === undefined || JSON.stringify(b.payload).length > MAX_CSV_BYTES)) return c.json({ detail: "Send the system's API response as payload (under 8 MB)." }, 422);
  if (csv.length > MAX_CSV_BYTES) return c.json({ detail: "That file is over 8 MB. Split it and load each part." }, 422);
  const me = actor(c);
  const now = nowIso();
  const mapping = b.mapping && typeof b.mapping === "object" ? Object.fromEntries(Object.entries(b.mapping as Record<string, unknown>).filter(([, v]) => typeof v === "string")) as Record<string, string> : {};
  const norm = system ? normalise(system as HrSystem, b.payload, mapping) : null;
  const plan = norm ? planHrisTable(norm.table, now) : planHrisImport(csv, now);
  const existing = (await listCases(db(c), tenant(c), { module: "ops", kind: ["joiner-onboarding", "mover-transfer", "leaver-offboarding"], limit: 500 }));
  const seen = new Set(existing.map((k) => { const f = (k.data as unknown as OpsCaseData).facts; return `${k.kind}|${f.employee_ref}|${f.start_date ?? f.effective_date ?? f.last_day}`; }));
  const create: typeof plan.candidates = [];
  const duplicates: Array<{ employee_ref: string; kind: string }> = [];
  for (const cand of plan.candidates) {
    const key = `${cand.kind}|${cand.employee_ref}|${cand.date}`;
    if (seen.has(key)) duplicates.push({ employee_ref: cand.employee_ref, kind: cand.kind });
    else {
      seen.add(key);
      create.push(cand);
    }
  }
  const summary = { system: system || "csv", notes: norm?.notes ?? [], columns: plan.columns, to_create: create.map((x) => ({ kind: x.kind, employee_ref: x.employee_ref, date: x.date })), already_raised: duplicates, skipped: plan.skipped.slice(0, 100), skipped_count: plan.skipped.length };
  if (b.commit !== true) return c.json({ committed: false, ...summary });
  const made: string[] = [];
  for (const cand of create) {
    const pack = PACK_BY_ID.get(cand.kind)!;
    const evidence = [{ id: `ev-${crypto.randomUUID().slice(0, 8)}`, source: "hris", record_id: cand.employee_ref, observed_at: now, expires_at: new Date(Date.parse(now) + 14 * 86400000).toISOString(), note: "HR system export", added_by: me }];
    const evaluation = evaluatePack(pack, cand.facts, evidence, me, now);
    const data: OpsCaseData = { pack: pack.id, title: cand.title, facts: cand.facts, evidence, evaluation };
    const k = await createCase(db(c), tenant(c), me, { module: "ops", kind: pack.id, state: evaluation.state, title: cand.title, owner: null, due: cand.date, priority: null, data: data as unknown as Record<string, unknown> });
    await audit(db(c), tenant(c), me, "case", k.id, "raised from HR system export", { kind: pack.id, state: k.state });
    made.push(k.id);
  }
  return c.json({ committed: true, created: made, ...summary }, 201);
});

app.post("/operate/cases", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const module = text(b.module, 10) as (typeof MODULES)[number];
  const me = actor(c);
  const now = nowIso();
  const data = (b.data && typeof b.data === "object" ? b.data : {}) as Record<string, unknown>;
  const owner = optText(b.owner, 120);
  const due = optText(b.due, 40);
  if (due && !Number.isFinite(Date.parse(due))) return c.json({ detail: "Due must be a date." }, 422);
  const priority = optText(b.priority, 10);
  let created: CaseRecord;
  if (module === "ops") {
    const pack = PACK_BY_ID.get(text(b.kind, 60));
    if (!pack) return c.json({ detail: `Pick one of: ${PACKS.map((p) => p.id).join(", ")}.` }, 422);
    const facts = coerceFacts(pack, (data.facts ?? {}) as Record<string, unknown>);
    const evidence = Array.isArray(data.evidence) ? (data.evidence as Array<Record<string, unknown>>).slice(0, 20).map((e) => readEvidence(e, me)) : [];
    const title = text(b.title, 200) || `${pack.name} ${String(Object.values(facts)[0] ?? "")}`.trim();
    const evaluation = evaluatePack(pack, facts, evidence, me, now);
    const caseData: OpsCaseData = { pack: pack.id, title, facts, evidence, evaluation };
    created = await createCase(db(c), tenant(c), me, { module, kind: pack.id, state: evaluation.state, title, owner, due, priority, data: caseData as unknown as Record<string, unknown> });
  } else if (module === "change") {
    const d = readChange({ ...data, title: b.title ?? data.title });
    if (!d.title) return c.json({ detail: "Give the change a title." }, 422);
    created = await createCase(db(c), tenant(c), me, { module, kind: d.type, state: "draft", title: d.title, owner: owner ?? me, due: d.window_start ?? due, priority, data: d as unknown as Record<string, unknown> });
  } else if (module === "raid") {
    const kind = text(b.kind, 20) as RaidKind;
    if (!RAID_KINDS.includes(kind)) return c.json({ detail: `Pick one of: ${RAID_KINDS.join(", ")}.` }, 422);
    const d = readRaid({ ...data, title: b.title ?? data.title, owner: owner ?? data.owner, due: due ?? data.due });
    if (!d.title) return c.json({ detail: "Give it a title." }, 422);
    if (kind === "decision" && !d.decision) return c.json({ detail: "Write down what was decided." }, 422);
    d.history.push({ at: now, by: me, event: "raised" });
    created = await createCase(db(c), tenant(c), me, { module, kind, state: initialState(kind), title: d.title, owner: d.owner ?? null, due: d.due ?? null, priority, data: d as unknown as Record<string, unknown> });
  } else if (module === "data") {
    const title = text(b.title, 200);
    if (!title) return c.json({ detail: "Give it a title." }, 422);
    created = await createCase(db(c), tenant(c), me, { module, kind: text(b.kind, 30) || "issue", state: "open", title, owner, due, priority, data: { description: text(data.description, 4000), source_id: optText(data.source_id, 60) } });
  } else return c.json({ detail: "module must be ops, change, raid or data." }, 422);
  await audit(db(c), tenant(c), me, "case", created.id, "raised", { module, kind: created.kind, state: created.state });
  return c.json(created, 201);
});

function expectRevision(b: Record<string, unknown>, k: { revision: number }) {
  if (b.expected_revision !== undefined && Number(b.expected_revision) !== k.revision) throw new StoreError("Someone else changed this item. Reload and try again.", 409);
}

app.put("/operate/cases/:id", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const k = await getCase(db(c), tenant(c), c.req.param("id"));
  if (!k) return c.json({ detail: "No such item." }, 404);
  expectRevision(b, k);
  const me = actor(c);
  const now = nowIso();
  const data = (b.data && typeof b.data === "object" ? b.data : {}) as Record<string, unknown>;
  const owner = b.owner === undefined ? k.owner : optText(b.owner, 120);
  const due = b.due === undefined ? k.due : optText(b.due, 40);
  const priority = b.priority === undefined ? k.priority : optText(b.priority, 10);
  let patch: Parameters<typeof saveCase>[3];
  let event = "edited";
  if (k.module === "ops") {
    if (["prepared", "done", "cancelled"].includes(k.state)) return c.json({ detail: `A ${k.state} case is closed for edits.` }, 409);
    const prev = k.data as unknown as OpsCaseData;
    const pack = PACK_BY_ID.get(prev.pack)!;
    const facts = data.facts ? { ...prev.facts, ...coerceFacts(pack, data.facts as Record<string, unknown>) } : prev.facts;
    const evaluation = evaluatePack(pack, facts, prev.evidence, me, now);
    // Any change to the facts invalidates an earlier review: the approval was for different facts.
    const next: OpsCaseData = { ...prev, title: text(b.title, 200) || prev.title, facts, evaluation, review: undefined };
    if (k.state === "approved") event = "edited after approval, approval cleared";
    patch = { state: evaluation.state, title: next.title, owner, due, priority, data: next as unknown as Record<string, unknown> };
  } else if (k.module === "change") {
    const st = k.state as ChangeState;
    if (!["draft", "rejected", "awaiting-approval", "approved"].includes(st)) return c.json({ detail: `A change that is ${st} cannot be edited. Record notes through its next step instead.` }, 409);
    const prev = k.data as unknown as ChangeData;
    const d = readChange({ ...data, title: b.title ?? data.title }, prev);
    const reset = st !== "draft" && st !== "rejected";
    if (reset) {
      d.approvals = [];
      event = "edited, back to draft and approvals cleared";
    }
    patch = { state: reset ? "draft" : st, kind: undefined, title: d.title || k.title, owner, due: d.window_start ?? due, priority, data: d as unknown as Record<string, unknown> } as Parameters<typeof saveCase>[3];
    await db(c).prepare("UPDATE op_cases SET kind = ? WHERE tenant_id = ? AND id = ? AND revision = ?").bind(d.type, tenant(c), k.id, k.revision).run();
  } else if (k.module === "raid") {
    if (k.kind === "decision") return c.json({ detail: "A recorded decision cannot change. Record a new decision that supersedes it." }, 409);
    if (k.state === "closed") return c.json({ detail: "Reopen it before editing." }, 409);
    const d = readRaid({ ...data, title: b.title ?? data.title, owner: b.owner ?? data.owner, due: b.due ?? data.due }, k.data as unknown as RaidData);
    d.history.push({ at: now, by: me, event: "edited" });
    patch = { title: d.title || k.title, owner: d.owner ?? null, due: d.due ?? null, priority, data: d as unknown as Record<string, unknown> };
  } else {
    patch = { title: text(b.title, 200) || k.title, owner, due, priority, data: { ...k.data, ...(data.description !== undefined ? { description: text(data.description, 4000) } : {}) } };
  }
  const saved = await saveCase(db(c), tenant(c), k, patch);
  await audit(db(c), tenant(c), me, "case", k.id, event, { state: saved.state });
  return c.json(saved);
});

app.post("/operate/cases/:id/evidence", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const k = await getCase<OpsCaseData>(db(c), tenant(c), c.req.param("id"));
  if (!k || k.module !== "ops") return c.json({ detail: "No such operations case." }, 404);
  if (["prepared", "done", "cancelled"].includes(k.state)) return c.json({ detail: `A ${k.state} case is closed for evidence.` }, 409);
  expectRevision(b, k);
  const me = actor(c);
  const ev = readEvidence(b, me);
  const pack = PACK_BY_ID.get(k.data.pack)!;
  const evidence = [...k.data.evidence, ev].slice(-50);
  const evaluation = evaluatePack(pack, k.data.facts, evidence, me, nowIso());
  const saved = await saveCase(db(c), tenant(c), k, { state: evaluation.state, data: { ...k.data, evidence, evaluation, review: undefined } });
  await audit(db(c), tenant(c), me, "case", k.id, "evidence added", { evidence: ev.id, source: ev.source, record: ev.record_id, state: saved.state });
  return c.json(saved);
});

/** One endpoint for every lifecycle step, so the rules live in the engines rather than the routes. */
app.post("/operate/cases/:id/action", async (c) => {
  const b = await body(c);
  const action = text(b.action, 30);
  const k = await getCase(db(c), tenant(c), c.req.param("id"));
  if (!k) return c.json({ detail: "No such item." }, 404);
  expectRevision(b, k);
  const me = actor(c);
  const now = nowIso();
  const reason = text(b.reason, 2000);
  const notes = text(b.notes, 4000);
  const approver = can(c, "approve");
  const approveActions = k.module === "ops" ? ["approve", "reject"] : k.module === "change" ? ["approve", "reject"] : [];
  const required: Action = approveActions.includes(action) ? "approve" : action === "prepare" ? "execute" : k.module === "raid" && action === "accept" ? (approver ? "approve" : "write") : "write";
  const denied = need(c, required);
  if (denied) return denied;
  let saved: CaseRecord;
  let detail: Record<string, unknown> = { action };
  if (k.module === "ops") {
    const data = k.data as unknown as OpsCaseData;
    const pack = PACK_BY_ID.get(data.pack)!;
    if (action === "evaluate") {
      const evaluation = evaluatePack(pack, data.facts, data.evidence, me, now);
      saved = await saveCase(db(c), tenant(c), k, { state: evaluation.state, data: { ...data, evaluation, review: undefined } as unknown as Record<string, unknown> });
      detail = { action, state: evaluation.state, reasons: evaluation.reasons, missing: evaluation.missing };
    } else if (action === "approve" || action === "reject") {
      const r = reviewCase(k.state as OpsState, data, { id: me, canApprove: approver }, action, reason, b.exception === true, now);
      saved = await saveCase(db(c), tenant(c), k, { state: r.state, data: r.data as unknown as Record<string, unknown> });
      detail = { action, reason, exception: r.data.review?.exception ?? false };
    } else if (action === "prepare") {
      const r = prepareCase(tenant(c), k.id, k.revision, k.state as OpsState, data, me, now);
      const task = await recordTask(db(c), tenant(c), k.id, r.task.dedupe_key, r.task);
      saved = await saveCase(db(c), tenant(c), k, { state: r.state, data: r.data as unknown as Record<string, unknown> });
      detail = { action, task: task.id, dedupe_key: r.task.dedupe_key, created: task.created };
    } else if (action === "complete") {
      if (k.state !== "prepared") return c.json({ detail: "Prepare the task before recording the outcome." }, 409);
      if (!notes) return c.json({ detail: "Record what was done, and where." }, 422);
      saved = await saveCase(db(c), tenant(c), k, { state: "done", data: { ...data, outcome: { by: me, at: now, notes } } as unknown as Record<string, unknown> });
    } else if (action === "cancel") {
      if (["done", "cancelled"].includes(k.state)) return c.json({ detail: `Already ${k.state}.` }, 409);
      if (!reason) return c.json({ detail: "Say why it is being cancelled." }, 422);
      saved = await saveCase(db(c), tenant(c), k, { state: "cancelled" });
      detail = { action, reason };
    } else return c.json({ detail: "Unknown step for an operations case." }, 422);
  } else if (k.module === "change") {
    const settings = await getSettings(db(c), tenant(c));
    const valid = ["submit", "approve", "reject", "start", "complete", "fail", "rollback", "review", "close", "cancel", "reopen"] as const;
    if (!(valid as readonly string[]).includes(action)) return c.json({ detail: "Unknown step for a change." }, 422);
    const t = transitionChange({ state: k.state as ChangeState, data: k.data as unknown as ChangeData, owner: k.created_by }, action as (typeof valid)[number], { id: me, canApprove: approver }, { reason, notes }, { now, freezes: settings.freezes });
    saved = await saveCase(db(c), tenant(c), k, { state: t.state, data: t.data as unknown as Record<string, unknown> });
    detail = { action, event: t.event, reason: reason || undefined };
  } else if (k.module === "raid") {
    const valid = ["mitigate", "accept", "close", "reopen", "supersede"] as const;
    if (!(valid as readonly string[]).includes(action)) return c.json({ detail: "Unknown step for a RAID item." }, 422);
    const t = transitionRaid({ kind: k.kind as RaidKind, state: k.state as RaidState, data: k.data as unknown as RaidData }, action as (typeof valid)[number], { id: me, canApprove: approver }, { reason, superseded_by: optText(b.superseded_by, 60) ?? undefined }, now);
    saved = await saveCase(db(c), tenant(c), k, { state: t.state, data: t.data as unknown as Record<string, unknown> });
    detail = { action, event: t.event, reason: reason || undefined };
  } else {
    if (action === "close") {
      if (k.state === "closed") return c.json({ detail: "Already closed." }, 409);
      if (!reason) return c.json({ detail: "Say how it was resolved." }, 422);
      saved = await saveCase(db(c), tenant(c), k, { state: "closed", data: { ...k.data, resolution: reason } });
    } else if (action === "reopen") {
      if (k.state !== "closed") return c.json({ detail: "Only a closed item can reopen." }, 409);
      saved = await saveCase(db(c), tenant(c), k, { state: "open" });
    } else return c.json({ detail: "Unknown step for a data issue." }, 422);
    detail = { action, reason: reason || undefined };
  }
  await audit(db(c), tenant(c), me, "case", k.id, action, detail);
  return c.json(saved);
});

// ===================================================================== data quality

function readExpectations(raw: unknown): Expectations {
  const e = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const list = (v: unknown) => (Array.isArray(v) ? v : typeof v === "string" ? v.split(",") : []).map((x) => text(x, 80)).filter(Boolean).slice(0, 50);
  const n = (v: unknown, hi: number) => (v === undefined || v === null || v === "" ? undefined : Math.max(0, Math.min(hi, Number(v) || 0)));
  return { freshness_days: n(e.freshness_days, 3650), required_columns: list(e.required_columns), unique_columns: list(e.unique_columns), max_null_pct: n(e.max_null_pct, 100) };
}

app.get("/operate/data/sources", async (c) => c.json(await listSources(db(c), tenant(c))));

app.post("/operate/data/sources", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const name = text(b.name, 120);
  if (!name) return c.json({ detail: "Name the data source, for example \"Sales ledger export\"." }, 422);
  const s = await createSource(db(c), tenant(c), { name, owner: optText(b.owner, 120), expectations: readExpectations(b.expectations) as Record<string, unknown> });
  await audit(db(c), tenant(c), actor(c), "source", s.id, "registered", { name });
  return c.json(s, 201);
});

app.get("/operate/data/sources/:id", async (c) => {
  const s = await getSource(db(c), tenant(c), c.req.param("id"));
  if (!s) return c.json({ detail: "No such data source." }, 404);
  return c.json({ ...s, history: await profileHistory(db(c), tenant(c), s.id) });
});

app.put("/operate/data/sources/:id", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const s = await updateSource(db(c), tenant(c), c.req.param("id"), { name: b.name === undefined ? undefined : text(b.name, 120), owner: b.owner === undefined ? undefined : optText(b.owner, 120), expectations: b.expectations === undefined ? undefined : (readExpectations(b.expectations) as Record<string, unknown>) });
  await audit(db(c), tenant(c), actor(c), "source", s.id, "expectations updated", s.expectations);
  return c.json(s);
});

/** Profile a new extract against the source's expectations and its previous load. A failure opens a data issue. */
app.post("/operate/data/sources/:id/profile", async (c) => {
  const denied = need(c, "write");
  if (denied) return denied;
  const b = await body(c);
  const s = await getSource(db(c), tenant(c), c.req.param("id"));
  if (!s) return c.json({ detail: "No such data source." }, 404);
  const csv = typeof b.csv === "string" ? b.csv : "";
  if (!csv.trim()) return c.json({ detail: "Paste or choose a CSV extract." }, 422);
  if (csv.length > MAX_CSV_BYTES) return c.json({ detail: "That file is over 8 MB." }, 422);
  const table = parseCsv(csv);
  const profile = profileTable(table.headers, table.rows);
  const result = assessQuality(profile, table, s.expectations as Expectations, (s.last_profile as Profile | null) ?? null, nowIso().slice(0, 10));
  await recordProfile(db(c), tenant(c), s.id, profile, result);
  let opened: CaseRecord | null = null;
  if (result.status === "fail") {
    const open = (await listCases(db(c), tenant(c), { module: "data", open: true })).find((k) => (k.data as { source_id?: string }).source_id === s.id);
    if (!open) {
      opened = await createCase(db(c), tenant(c), actor(c), { module: "data", kind: "quality", state: "open", title: `${s.name} failed its quality checks`, owner: s.owner, due: null, priority: "high", data: { source_id: s.id, description: result.findings.filter((f) => f.severity === "critical").map((f) => f.detail).join(" ") } });
      await audit(db(c), tenant(c), actor(c), "case", opened.id, "raised", { module: "data", source: s.id, automatic: true });
    }
  }
  await audit(db(c), tenant(c), actor(c), "source", s.id, "profiled", { rows: profile.rows, score: result.score, status: result.status });
  return c.json({ profile, result, opened_case: opened?.id ?? null });
});

/** Profile an already-loaded FP&A dataset: coverage by month and account, so a gap shows before the board pack does. */
app.get("/operate/data/coverage", async (c) => {
  const all = await listDatasets(db(c), tenant(c));
  const view = await loadView(db(c), tenant(c), { datasets: activeActuals(all) });
  const pl = view.buckets.filter((bk) => (PL_TYPES as string[]).includes(bk.type) || bk.type === "unmapped");
  const gaps: Array<{ code: string; name: string; missing: string[] }> = [];
  for (const bk of pl) {
    const have = Object.keys(bk.values);
    const first = have.sort()[0];
    const missing = view.periods.filter((p) => p >= first && !bk.values[p]);
    if (missing.length && missing.length < view.periods.length) gaps.push({ code: bk.code, name: bk.name, missing });
  }
  return c.json({ periods: view.periods, entities: view.entities, gaps: gaps.slice(0, 100), reconciliation: view.reconciliation, fx_issues: view.issues });
});

export default app;
