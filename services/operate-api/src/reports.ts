/**
 * Glue between the store and the pure FP&A functions: load the right datasets, resolve mappings,
 * fold, and return statements with a reconciliation that proves nothing was dropped.
 */
import {
  aggregate,
  insights,
  MAPPING_THRESHOLD,
  periodRange,
  PL_TYPES,
  profitAndLoss,
  suggestMapping,
  type Account,
  type Bucket,
  type Insight,
  type Line,
  type StatementRow,
} from "./fpa";
import { distinctSources, getSettings, listAccounts, listDatasets, listFx, listMappings, sumLines, type Dataset, type Settings } from "./store";

export interface View {
  periods: string[];
  rows: StatementRow[];
  buckets: Bucket[];
  datasets: Array<Pick<Dataset, "id" | "name" | "status" | "kind">>;
  issues: ReturnType<typeof aggregate>["issues"];
  eliminated_minor: number;
  reconciliation: { source_total_minor: number; statement_total_minor: number; excluded_fx_minor: number; eliminated_minor: number; balance_sheet_minor: number; ties: boolean };
  entities: string[];
}

export async function loadView(
  db: D1Database,
  tenant: string,
  opts: { datasets: Dataset[]; from?: string; to?: string; entities?: string[]; consolidated?: boolean; settings?: Settings; accounts?: Account[] }
): Promise<View> {
  const settings = opts.settings ?? (await getSettings(db, tenant));
  const [accounts, mappings, fx] = await Promise.all([opts.accounts ?? listAccounts(db, tenant), listMappings(db, tenant), listFx(db, tenant)]);
  const map = new Map(mappings.map((m) => [m.source_key, m.code]));
  const conv = new Map(opts.datasets.map((d) => [d.id, d.convention]));
  const summed = await sumLines(db, tenant, opts.datasets.map((d) => d.id), { from: opts.from, to: opts.to, entities: opts.entities });
  const lines: Line[] = summed.map((s) => ({
    dataset_id: s.dataset_id,
    entity: s.entity,
    source_account: s.source,
    account_code: map.get(s.source_key) ?? null,
    period: s.period,
    amount_minor: s.amount_minor,
    currency: s.currency,
    convention: conv.get(s.dataset_id) ?? "natural",
  }));
  const entities = [...new Set(lines.map((l) => l.entity))].sort();
  const consolidated = opts.consolidated ?? entities.length > 1;
  const { buckets, issues, eliminated_minor } = aggregate(lines, accounts, { groupCurrency: settings.group_currency, fx, consolidated });
  const found = [...new Set(lines.map((l) => l.period))].sort();
  const periods = found.length ? periodRange(opts.from && opts.from < found[0] ? found[0] : opts.from ?? found[0], opts.to ?? found[found.length - 1]) : [];
  const rows = profitAndLoss(buckets, periods);
  // Reconciliation: everything converted that was loaded is either on a P&L row (including
  // Unmapped), on a balance sheet account, eliminated, or reported as missing an FX rate.
  const isPl = (b: Bucket) => (PL_TYPES as string[]).includes(b.type) || b.type === "unmapped";
  const total = (b: Bucket) => Object.values(b.values).reduce((a, v) => a + v, 0);
  const statementTotal = buckets.filter(isPl).reduce((a, b) => a + total(b), 0);
  const plLineSum = rows.filter((r) => r.kind === "line").reduce((a, r) => a + r.total, 0);
  const balanceSheet = buckets.filter((b) => !isPl(b)).reduce((a, b) => a + total(b), 0);
  return {
    periods,
    rows,
    buckets,
    datasets: opts.datasets.map((d) => ({ id: d.id, name: d.name, status: d.status, kind: d.kind })),
    issues,
    eliminated_minor,
    reconciliation: {
      source_total_minor: statementTotal + balanceSheet,
      statement_total_minor: plLineSum,
      excluded_fx_minor: issues.reduce((a, i) => a + i.amount_minor, 0),
      eliminated_minor,
      balance_sheet_minor: balanceSheet,
      ties: plLineSum === statementTotal,
    },
    entities,
  };
}

export const activeActuals = (all: Dataset[]) => all.filter((d) => d.kind === "actual" && d.status !== "superseded");
export const approvedBudget = (all: Dataset[]) => all.find((d) => d.kind === "budget" && (d.status === "approved" || d.status === "locked")) ?? null;

/** Every source account seen in any load, with its mapping or the best suggestion for a person to confirm. */
export async function mappingQueue(db: D1Database, tenant: string) {
  const [sources, mappings, accounts] = await Promise.all([distinctSources(db, tenant), listMappings(db, tenant), listAccounts(db, tenant)]);
  const byKey = new Map(mappings.map((m) => [m.source_key, m]));
  const learned = new Map(mappings.filter((m) => m.code && m.method === "manual").map((m) => [m.source_key, m.code!]));
  return sources
    .map((s) => {
      const m = byKey.get(s.source_key);
      const suggestion = m?.code ? null : suggestMapping(s.source, accounts, learned);
      return {
        source_key: s.source_key,
        source: s.source,
        lines: Number(s.lines),
        amount_minor: Number(s.amount_minor),
        code: m?.code ?? null,
        method: m?.method ?? "none",
        confidence: m?.confidence ?? 0,
        suggested: suggestion?.code ?? m?.suggested ?? null,
        suggested_confidence: suggestion?.confidence ?? 0,
      };
    })
    .sort((a, b) => Number(!!a.code) - Number(!!b.code) || b.amount_minor - a.amount_minor);
}

export { MAPPING_THRESHOLD };

export async function computeInsights(db: D1Database, tenant: string, today: string): Promise<{ insights: Insight[]; view: View | null }> {
  const [settings, all] = await Promise.all([getSettings(db, tenant), listDatasets(db, tenant)]);
  const actuals = activeActuals(all);
  const accounts = await listAccounts(db, tenant);
  const view = actuals.length ? await loadView(db, tenant, { datasets: actuals, settings, accounts }) : null;
  const budgetSet = approvedBudget(all);
  const budgetView = budgetSet && view?.periods.length ? await loadView(db, tenant, { datasets: [budgetSet], from: view.periods[0], to: view.periods[view.periods.length - 1], settings, accounts }) : null;
  const queue = await mappingQueue(db, tenant);
  const unmapped = queue.filter((q) => !q.code);
  const latest = view?.periods[view.periods.length - 1];
  const cash = view && latest ? view.buckets.filter((b) => b.type === "cash").reduce((a, b) => a + (b.values[latest] ?? 0), 0) : null;
  const list = insights({
    actual: view?.rows ?? [],
    actualPeriods: view?.periods ?? [],
    budget: budgetView ? { rows: budgetView.rows, name: budgetSet!.name } : null,
    cashBalance: cash && cash > 0 ? cash : null,
    unmapped: { lines: unmapped.length, amount_minor: unmapped.reduce((a, u) => a + u.amount_minor, 0), total_minor: queue.reduce((a, q) => a + q.amount_minor, 0) },
    fxIssues: view?.issues ?? [],
    today,
    thresholds: { variance_abs_minor: settings.variance_abs_minor, variance_pct: settings.variance_pct },
    currency: settings.group_currency,
  });
  return { insights: list, view };
}
