/**
 * Basyrix Operate FP&A: pure functions, no I/O. The store loads rows, these turn them into
 * statements, variances, forecasts and insights.
 *
 * Built against the complaints finance teams make about Excel-bound FP&A tools (Datarails in
 * particular): months to set up, mappings that break when a new account or column appears,
 * proprietary formulas, no quick way to lock a version, AI that only answers what it is asked.
 * So here: any CSV export loads in one step, an unknown account lands in a visible "Unmapped" line
 * instead of disappearing (totals always reconcile to the file), a mapping fixed once is learned for
 * every later load, versions lock, and insights are pushed rather than waited for.
 *
 * Money is integer minor units throughout (GBP 1,250.00 = 125000). Never floats for storage.
 */
import { findColumn, normalisePeriod, parseCsv, parseMoney } from "./csv";

export type AccountType =
  | "revenue"
  | "cogs"
  | "opex"
  | "da"
  | "other_income"
  | "other_expense"
  | "tax"
  | "cash"
  | "asset"
  | "liability"
  | "equity";

export interface Account {
  code: string;
  name: string;
  type: AccountType;
  /** Reporting group inside the type, e.g. "People", "Technology". */
  group?: string;
  /** Intercompany balances are eliminated in a consolidated view. */
  intercompany?: boolean;
}

export const PL_TYPES: AccountType[] = ["revenue", "cogs", "opex", "da", "other_income", "other_expense", "tax"];
const CREDIT_NORMAL = new Set<AccountType>(["revenue", "other_income", "liability", "equity"]);
const INCOME_TYPES = new Set<AccountType>(["revenue", "other_income"]);

/** A starting chart of accounts for a UK small or mid-sized business. Every tenant can edit it. */
export const DEFAULT_ACCOUNTS: Account[] = [
  { code: "4000", name: "Revenue", type: "revenue", group: "Revenue" },
  { code: "4100", name: "Other revenue", type: "revenue", group: "Revenue" },
  { code: "4900", name: "Intercompany revenue", type: "revenue", group: "Revenue", intercompany: true },
  { code: "5000", name: "Cost of sales", type: "cogs", group: "Cost of sales" },
  { code: "5100", name: "Hosting and delivery costs", type: "cogs", group: "Cost of sales" },
  { code: "5900", name: "Intercompany charges", type: "cogs", group: "Cost of sales", intercompany: true },
  { code: "6000", name: "Salaries and wages", type: "opex", group: "People" },
  { code: "6100", name: "Employer taxes and pensions", type: "opex", group: "People" },
  { code: "6200", name: "Contractors", type: "opex", group: "People" },
  { code: "6300", name: "Rent and facilities", type: "opex", group: "Premises" },
  { code: "6400", name: "Software and subscriptions", type: "opex", group: "Technology" },
  { code: "6500", name: "Cloud and IT", type: "opex", group: "Technology" },
  { code: "6600", name: "Marketing and advertising", type: "opex", group: "Sales and marketing" },
  { code: "6650", name: "Sales commissions", type: "opex", group: "Sales and marketing" },
  { code: "6700", name: "Travel and expenses", type: "opex", group: "General and admin" },
  { code: "6800", name: "Professional fees", type: "opex", group: "General and admin" },
  { code: "6850", name: "Insurance", type: "opex", group: "General and admin" },
  { code: "6900", name: "Other operating expenses", type: "opex", group: "General and admin" },
  { code: "7000", name: "Depreciation and amortisation", type: "da", group: "D&A" },
  { code: "7100", name: "Interest income", type: "other_income", group: "Finance" },
  { code: "7200", name: "Interest and bank charges", type: "other_expense", group: "Finance" },
  { code: "8000", name: "Corporation tax", type: "tax", group: "Tax" },
  { code: "1000", name: "Cash at bank", type: "cash", group: "Cash" },
  { code: "1100", name: "Trade debtors", type: "asset", group: "Working capital" },
  { code: "1200", name: "Intercompany receivable", type: "asset", group: "Working capital", intercompany: true },
  { code: "2000", name: "Trade creditors", type: "liability", group: "Working capital" },
  { code: "2100", name: "VAT and PAYE", type: "liability", group: "Tax" },
  { code: "3000", name: "Share capital and reserves", type: "equity", group: "Equity" },
];

/** Keyword rules for suggesting a mapping. First match wins, so order specific before general. */
const RULES: Array<[RegExp, string]> = [
  [/inter.?company|intra.?group|\bic\b/i, "IC"],
  [/depreciation|amortis|amortiz/i, "7000"],
  [/corporation tax|income tax expense|tax charge/i, "8000"],
  [/interest (income|received)|bank interest received/i, "7100"],
  [/interest|bank charge|finance cost/i, "7200"],
  [/cash|bank account|current account|petty/i, "1000"],
  [/debtor|receivable/i, "1100"],
  [/creditor|payable|accrual/i, "2000"],
  [/vat|paye|national insurance|payroll liabilit/i, "2100"],
  [/share capital|retained|reserve|equity/i, "3000"],
  [/cost of (sales|goods|revenue)|cogs|direct cost|materials|purchases/i, "5000"],
  [/hosting|aws|azure|gcp|cloudflare|infrastructure/i, "5100"],
  [/employer|pension|\bni\b|social security/i, "6100"],
  [/salar|wage|payroll|bonus|staff cost/i, "6000"],
  [/contractor|freelance|consultant|temp/i, "6200"],
  [/rent|lease|premises|utilit|office|facilit/i, "6300"],
  [/software|subscription|saas|licen[cs]e/i, "6400"],
  [/\bit\b|computer|hardware|telecom|phone|broadband/i, "6500"],
  [/commission/i, "6650"],
  [/marketing|advertis|promotion|events|sponsor/i, "6600"],
  [/travel|subsistence|expenses|mileage|hotel/i, "6700"],
  [/legal|accountan|audit|professional|advisory/i, "6800"],
  [/insurance/i, "6850"],
  [/other income|sundry income/i, "4100"],
  [/revenue|sales|turnover|income|fees earned|subscription revenue/i, "4000"],
  [/expense|overhead|general|admin|sundry/i, "6900"],
];

export interface MappingSuggestion {
  code: string | null;
  confidence: number;
  method: "learned" | "code" | "name" | "rule" | "none";
}

function tokens(s: string): Set<string> {
  return new Set(s.toLowerCase().split(/[^a-z0-9]+/).filter((t) => t.length > 1));
}

/**
 * Where a source account belongs. Learned mappings (someone fixed it before) win, then an exact
 * code, then name similarity, then keyword rules. Anything under 0.75 confidence is left for a
 * person: suggested, shown, not silently applied.
 */
export function suggestMapping(source: string, accounts: Account[], learned: Map<string, string>): MappingSuggestion {
  const key = source.trim().toLowerCase();
  const known = learned.get(key);
  if (known && accounts.some((a) => a.code === known)) return { code: known, confidence: 1, method: "learned" };
  const codeMatch = source.match(/^\s*(\d{3,6})\b/);
  if (codeMatch) {
    const exact = accounts.find((a) => a.code === codeMatch[1]);
    if (exact) return { code: exact.code, confidence: 0.95, method: "code" };
  }
  const sourceTokens = tokens(source);
  let best: { code: string; score: number } | null = null;
  for (const account of accounts) {
    const target = tokens(account.name);
    const overlap = [...sourceTokens].filter((t) => target.has(t)).length;
    const union = new Set([...sourceTokens, ...target]).size || 1;
    const score = overlap / union;
    if (!best || score > best.score) best = { code: account.code, score };
  }
  if (best && best.score >= 0.6) return { code: best.code, confidence: Math.min(0.9, 0.5 + best.score / 2), method: "name" };
  for (const [re, code] of RULES) {
    if (!re.test(source)) continue;
    if (code === "IC") {
      const ic = accounts.find((a) => a.intercompany && (/revenue|income|sales/i.test(source) ? a.type === "revenue" : /receivable|debtor/i.test(source) ? a.type === "asset" : a.type === "cogs"));
      if (ic) return { code: ic.code, confidence: 0.8, method: "rule" };
      continue;
    }
    if (accounts.some((a) => a.code === code)) return { code, confidence: 0.8, method: "rule" };
  }
  if (best && best.score > 0) return { code: best.code, confidence: 0.3 + best.score / 2, method: "name" };
  return { code: null, confidence: 0, method: "none" };
}

export const MAPPING_THRESHOLD = 0.75;

export type SignConvention = "natural" | "debit_positive";

export interface ParsedLine {
  entity: string;
  source_account: string;
  period: string;
  amount_minor: number;
  currency: string;
}

export interface ParseResult {
  lines: ParsedLine[];
  convention: SignConvention;
  /** Rows that could not be read, with the reason, so nothing vanishes unexplained. */
  rejected: Array<{ row: number; reason: string }>;
  columns: Record<string, string | null>;
  /** "Wide" files (one column per month) are unpivoted; this lists the period columns found. */
  period_columns: string[];
}

/**
 * Reads a ledger export in either shape finance teams have: long (one row per account per period,
 * with Debit/Credit or Amount) or wide (one row per account, one column per month, which is how
 * most management-accounts and budget spreadsheets look). Detects which, says which columns it
 * used, and rejects rows it cannot read with a reason instead of guessing.
 */
export function parseLedger(csv: string, defaults: { entity: string; currency: string; period?: string }): ParseResult {
  const { headers, rows } = parseCsv(csv);
  if (headers.length === 0) return { lines: [], convention: "natural", rejected: [{ row: 0, reason: "the file is empty" }], columns: {}, period_columns: [] };
  const col = {
    account: findColumn(headers, ["account", "account name", "nominal", "gl account", "gl", "description", "line", "category", "account code", "code", "name"]),
    code: findColumn(headers, ["account code", "code", "nominal code", "gl code"]),
    period: findColumn(headers, ["period", "month", "date", "posting date", "transaction date", "fiscal period"]),
    amount: findColumn(headers, ["amount", "value", "net", "balance", "total", "actual", "budget", "forecast"]),
    debit: findColumn(headers, ["debit", "dr"]),
    credit: findColumn(headers, ["credit", "cr"]),
    entity: findColumn(headers, ["entity", "company", "subsidiary", "business unit", "legal entity"]),
    currency: findColumn(headers, ["currency", "ccy", "curr"]),
  };
  const periodColumns = headers.map((h, i) => ({ h, i, p: normalisePeriod(h) })).filter((x) => x.p);
  // One column per month. A single month column counts too, as long as there is no Amount column.
  const wide = col.period === -1 && (periodColumns.length >= 2 || (periodColumns.length === 1 && col.amount === -1 && col.debit === -1));
  const convention: SignConvention = col.debit !== -1 && col.credit !== -1 ? "debit_positive" : "natural";
  const lines: ParsedLine[] = [];
  const rejected: Array<{ row: number; reason: string }> = [];
  const accountIndex = col.account !== -1 ? col.account : col.code;
  if (accountIndex === -1) {
    return { lines, convention, rejected: [{ row: 0, reason: "no account or description column found" }], columns: { account: null }, period_columns: [] };
  }
  rows.forEach((row, n) => {
    const rowNo = n + 2;
    const name = row[accountIndex] ?? "";
    const code = col.code !== -1 && col.code !== accountIndex ? row[col.code] ?? "" : "";
    const source = [code, name].filter(Boolean).join(" ").trim();
    if (!source) return rejected.push({ row: rowNo, reason: "no account" });
    if (/^(total|sub ?total|net (profit|loss)|gross profit)\b/i.test(name)) return rejected.push({ row: rowNo, reason: "subtotal row skipped (recomputed from the lines)" });
    const entity = (col.entity !== -1 && row[col.entity]) || defaults.entity;
    const currency = ((col.currency !== -1 && row[col.currency]) || defaults.currency).toUpperCase();
    if (!/^[A-Z]{3}$/.test(currency)) return rejected.push({ row: rowNo, reason: `currency "${currency}" is not a 3-letter code` });
    if (wide) {
      for (const pc of periodColumns) {
        const raw = row[pc.i] ?? "";
        if (!raw) continue;
        const amount = parseMoney(raw);
        if (amount === null) {
          rejected.push({ row: rowNo, reason: `"${raw}" in ${pc.h} is not an amount` });
          continue;
        }
        if (amount !== 0) lines.push({ entity, source_account: source, period: pc.p!, amount_minor: amount, currency });
      }
      return;
    }
    const period = col.period !== -1 ? normalisePeriod(row[col.period] ?? "") : defaults.period ?? null;
    if (!period) return rejected.push({ row: rowNo, reason: `no readable period${col.period !== -1 ? ` in "${row[col.period] ?? ""}"` : ""}` });
    let amount: number | null;
    if (convention === "debit_positive") {
      const rawDr = row[col.debit] ?? "";
      const rawCr = row[col.credit] ?? "";
      const dr = parseMoney(rawDr);
      const cr = parseMoney(rawCr);
      // A blank side is zero; a side with text that is not a number is an error, not zero.
      amount = (rawDr && rawDr !== "-" && dr === null) || (rawCr && rawCr !== "-" && cr === null) ? null : (dr ?? 0) - (cr ?? 0);
    } else amount = col.amount !== -1 ? parseMoney(row[col.amount] ?? "") : null;
    if (amount === null) return rejected.push({ row: rowNo, reason: "no readable amount" });
    if (amount !== 0) lines.push({ entity, source_account: source, period, amount_minor: amount, currency });
  });
  const name = (i: number) => (i === -1 ? null : headers[i]);
  return {
    lines,
    convention,
    rejected,
    columns: { account: name(accountIndex), code: name(col.code), period: wide ? "one column per month" : name(col.period), amount: convention === "debit_positive" ? `${name(col.debit)} minus ${name(col.credit)}` : name(col.amount), entity: name(col.entity), currency: name(col.currency) },
    period_columns: wide ? periodColumns.map((p) => p.h) : [],
  };
}

/** A stored ledger line, as the store hands it back. */
export interface Line {
  dataset_id: string;
  entity: string;
  source_account: string;
  account_code: string | null;
  period: string;
  amount_minor: number;
  currency: string;
  convention: SignConvention;
}

/** Positive means "more of what this account normally holds": income for revenue, cost for costs. */
export function naturalAmount(line: Line, account: Account | undefined): number {
  if (line.convention === "natural" || !account) return line.amount_minor;
  return CREDIT_NORMAL.has(account.type) ? -line.amount_minor : line.amount_minor;
}

export interface FxRate {
  currency: string;
  period: string;
  /** Group-currency units per one unit of `currency`, e.g. USD->GBP 0.79. */
  rate: number;
}

export interface ConsolidationIssue {
  kind: "missing_fx";
  currency: string;
  period: string;
  amount_minor: number;
}

export interface Bucket {
  /** account code, or "unmapped" */
  code: string;
  name: string;
  type: AccountType | "unmapped";
  group: string;
  values: Record<string, number>;
}

/**
 * Folds lines into per-account, per-period amounts in the group currency. Intercompany accounts
 * are eliminated when `consolidated` is set (more than one entity combined), which is what keeps a
 * group P&L from counting the same revenue twice. A line in a currency with no rate for its period
 * is not converted at a guessed rate: it is excluded and reported, loudly.
 */
export function aggregate(
  lines: Line[],
  accounts: Account[],
  opts: { groupCurrency: string; fx: FxRate[]; consolidated: boolean }
): { buckets: Bucket[]; issues: ConsolidationIssue[]; eliminated_minor: number } {
  const byCode = new Map(accounts.map((a) => [a.code, a]));
  const rate = new Map(opts.fx.map((r) => [`${r.currency}:${r.period}`, r.rate]));
  const buckets = new Map<string, Bucket>();
  const issues = new Map<string, ConsolidationIssue>();
  let eliminated = 0;
  for (const line of lines) {
    const account = line.account_code ? byCode.get(line.account_code) : undefined;
    let amount = naturalAmount(line, account);
    if (line.currency !== opts.groupCurrency) {
      const r = rate.get(`${line.currency}:${line.period}`);
      if (r === undefined) {
        const key = `${line.currency}:${line.period}`;
        const issue = issues.get(key) ?? { kind: "missing_fx" as const, currency: line.currency, period: line.period, amount_minor: 0 };
        issue.amount_minor += line.amount_minor;
        issues.set(key, issue);
        continue;
      }
      amount = Math.round(amount * r);
    }
    if (opts.consolidated && account?.intercompany) {
      eliminated += Math.abs(amount);
      continue;
    }
    const code = account ? account.code : "unmapped";
    const bucket = buckets.get(code) ?? {
      code,
      name: account ? account.name : "Unmapped",
      type: account ? account.type : "unmapped",
      group: account ? account.group ?? account.type : "Unmapped",
      values: {},
    };
    bucket.values[line.period] = (bucket.values[line.period] ?? 0) + amount;
    buckets.set(code, bucket);
  }
  return { buckets: [...buckets.values()], issues: [...issues.values()], eliminated_minor: eliminated };
}

export interface StatementRow {
  key: string;
  label: string;
  kind: "line" | "group" | "subtotal" | "total";
  type?: AccountType | "unmapped";
  values: Record<string, number>;
  total: number;
}

function sum(values: Record<string, number>, periods: string[]): number {
  return periods.reduce((acc, p) => acc + (values[p] ?? 0), 0);
}

function addInto(target: Record<string, number>, values: Record<string, number>, sign = 1): void {
  for (const [p, v] of Object.entries(values)) target[p] = (target[p] ?? 0) + sign * v;
}

/**
 * A management P&L: Revenue, Cost of sales, Gross profit, operating costs by group, EBITDA, D&A,
 * finance, tax, Net profit. Subtotals are computed here, never taken from the file. An "Unmapped"
 * line is shown whenever anything is unmapped, outside the subtotals, so the statement still ties
 * back to the uploaded total and nobody mistakes a gap for a margin.
 */
export function profitAndLoss(buckets: Bucket[], periods: string[]): StatementRow[] {
  const rows: StatementRow[] = [];
  const pl = buckets.filter((b) => (PL_TYPES as string[]).includes(b.type) || b.type === "unmapped");
  const of = (type: AccountType) => pl.filter((b) => b.type === type).sort((a, b) => a.code.localeCompare(b.code));
  const push = (key: string, label: string, kind: StatementRow["kind"], values: Record<string, number>, type?: StatementRow["type"]) =>
    rows.push({ key, label, kind, type, values, total: sum(values, periods) });
  const section = (type: AccountType, label: string): Record<string, number> => {
    const total: Record<string, number> = {};
    for (const b of of(type)) {
      push(b.code, b.name, "line", b.values, type);
      addInto(total, b.values);
    }
    push(`total_${type}`, label, "subtotal", total, type);
    return total;
  };
  const revenue = section("revenue", "Total revenue");
  const cogs = section("cogs", "Total cost of sales");
  const gross: Record<string, number> = {};
  addInto(gross, revenue);
  addInto(gross, cogs, -1);
  push("gross_profit", "Gross profit", "total", gross);
  const opexTotal: Record<string, number> = {};
  const groups = new Map<string, Bucket[]>();
  for (const b of of("opex")) groups.set(b.group, [...(groups.get(b.group) ?? []), b]);
  for (const [group, items] of groups) {
    const g: Record<string, number> = {};
    for (const b of items) {
      push(b.code, b.name, "line", b.values, "opex");
      addInto(g, b.values);
    }
    push(`group_${group}`, `${group} total`, "group", g, "opex");
    addInto(opexTotal, g);
  }
  push("total_opex", "Total operating costs", "subtotal", opexTotal, "opex");
  const ebitda: Record<string, number> = {};
  addInto(ebitda, gross);
  addInto(ebitda, opexTotal, -1);
  push("ebitda", "EBITDA", "total", ebitda);
  const da = section("da", "Depreciation and amortisation");
  const otherIncome = section("other_income", "Other income");
  const otherExpense = section("other_expense", "Finance and other costs");
  const pbt: Record<string, number> = {};
  addInto(pbt, ebitda);
  addInto(pbt, da, -1);
  addInto(pbt, otherIncome);
  addInto(pbt, otherExpense, -1);
  push("profit_before_tax", "Profit before tax", "total", pbt);
  const tax = section("tax", "Tax");
  const net: Record<string, number> = {};
  addInto(net, pbt);
  addInto(net, tax, -1);
  push("net_profit", "Net profit", "total", net);
  const unmapped = pl.find((b) => b.type === "unmapped");
  if (unmapped && sum(unmapped.values, periods) !== 0) push("unmapped", "Unmapped (not in any line above)", "line", unmapped.values, "unmapped");
  return rows;
}

export interface VarianceRow {
  key: string;
  label: string;
  kind: StatementRow["kind"];
  actual: number;
  budget: number;
  variance: number;
  variance_pct: number | null;
  favourable: boolean | null;
}

/** Whether more of a row is good: income and profit lines yes, cost lines no. */
function moreIsBetter(row: StatementRow): boolean {
  if (row.kind === "total") return true;
  return row.type === undefined ? true : INCOME_TYPES.has(row.type as AccountType);
}

/** Actual against budget for the selected periods, row by row, with the sign people expect. */
export function budgetVsActual(actual: StatementRow[], budget: StatementRow[], periods: string[]): VarianceRow[] {
  const budgetByKey = new Map(budget.map((r) => [r.key, r]));
  const keys = [...actual.map((r) => r.key), ...budget.filter((r) => !actual.some((a) => a.key === r.key)).map((r) => r.key)];
  const meta = new Map([...budget, ...actual].map((r) => [r.key, r]));
  return keys.map((key) => {
    const a = actual.find((r) => r.key === key);
    const b = budgetByKey.get(key);
    const row = meta.get(key)!;
    const av = a ? sum(a.values, periods) : 0;
    const bv = b ? sum(b.values, periods) : 0;
    const variance = av - bv;
    const better = moreIsBetter(row);
    return {
      key,
      label: row.label,
      kind: row.kind,
      actual: av,
      budget: bv,
      variance,
      variance_pct: bv === 0 ? null : Math.round((variance / Math.abs(bv)) * 1000) / 10,
      favourable: variance === 0 ? null : better ? variance > 0 : variance < 0,
    };
  });
}

export interface Drivers {
  /** Monthly revenue growth, percent. */
  revenue_growth_pct: number;
  /** Cost of sales as a percent of revenue; null keeps the historical ratio. */
  cogs_pct_of_revenue: number | null;
  /** Monthly growth in operating costs, percent. */
  opex_growth_pct: number;
  /** Extra monthly cost from hires: count and fully loaded monthly cost each, from a month. */
  hires: Array<{ from: string; count: number; monthly_cost_minor: number }>;
  /** One-off amounts on a specific account and month. */
  one_offs: Array<{ code: string; period: string; amount_minor: number }>;
}

export const DEFAULT_DRIVERS: Drivers = { revenue_growth_pct: 0, cogs_pct_of_revenue: null, opex_growth_pct: 0, hires: [], one_offs: [] };

export function addMonths(period: string, n: number): string {
  const [y, m] = period.split("-").map(Number);
  const d = new Date(Date.UTC(y, m - 1 + n, 1));
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
}

export function periodRange(from: string, to: string): string[] {
  const out: string[] = [];
  for (let p = from; p <= to && out.length < 240; p = addMonths(p, 1)) out.push(p);
  return out;
}

/**
 * A driver-based forecast: start from the average of the last `basePeriods` actual months per
 * account (the run rate), then grow revenue and costs by the drivers, hold cost of sales at the
 * chosen or historical ratio, add hires and one-offs. Every number traces to a driver someone can
 * read, rather than to a formula buried in a cell.
 */
export function forecast(buckets: Bucket[], basePeriods: string[], start: string, months: number, drivers: Drivers): Bucket[] {
  const plBuckets = buckets.filter((b) => (PL_TYPES as string[]).includes(b.type));
  const avg = (b: Bucket) => Math.round(basePeriods.reduce((a, p) => a + (b.values[p] ?? 0), 0) / Math.max(1, basePeriods.length));
  const baseRevenue = plBuckets.filter((b) => b.type === "revenue").reduce((a, b) => a + avg(b), 0);
  const baseCogs = plBuckets.filter((b) => b.type === "cogs").reduce((a, b) => a + avg(b), 0);
  const cogsRatio = drivers.cogs_pct_of_revenue !== null ? drivers.cogs_pct_of_revenue / 100 : baseRevenue > 0 ? baseCogs / baseRevenue : 0;
  const out = new Map<string, Bucket>();
  const periods = Array.from({ length: Math.max(0, Math.min(36, months)) }, (_, i) => addMonths(start, i));
  for (const b of plBuckets) {
    const base = avg(b);
    const values: Record<string, number> = {};
    periods.forEach((p, i) => {
      const t = i + 1;
      if (b.type === "revenue" || b.type === "other_income") values[p] = Math.round(base * Math.pow(1 + drivers.revenue_growth_pct / 100, t));
      else if (b.type === "cogs") {
        const revenueShare = baseCogs > 0 ? base / baseCogs : 0;
        const projectedRevenue = baseRevenue * Math.pow(1 + drivers.revenue_growth_pct / 100, t);
        values[p] = Math.round(projectedRevenue * cogsRatio * revenueShare);
      } else if (b.type === "opex") values[p] = Math.round(base * Math.pow(1 + drivers.opex_growth_pct / 100, t));
      else values[p] = base;
    });
    out.set(b.code, { ...b, values });
  }
  const salaries = out.get("6000") ?? { code: "6000", name: "Salaries and wages", type: "opex" as const, group: "People", values: {} };
  for (const hire of drivers.hires) {
    for (const p of periods) if (p >= hire.from) salaries.values[p] = (salaries.values[p] ?? 0) + hire.count * hire.monthly_cost_minor;
  }
  if (drivers.hires.length) out.set("6000", salaries);
  for (const one of drivers.one_offs) {
    const b = out.get(one.code);
    if (b && periods.includes(one.period)) b.values[one.period] = (b.values[one.period] ?? 0) + one.amount_minor;
  }
  return [...out.values()];
}

export interface Insight {
  id: string;
  severity: "info" | "warn" | "critical";
  title: string;
  detail: string;
  view: "statements" | "variance" | "data" | "forecast" | "versions";
  amount_minor?: number;
}

export interface InsightInput {
  actual: StatementRow[];
  actualPeriods: string[];
  budget?: { rows: StatementRow[]; name: string } | null;
  cashBalance?: number | null;
  unmapped: { lines: number; amount_minor: number; total_minor: number };
  fxIssues: ConsolidationIssue[];
  today: string;
  thresholds: { variance_abs_minor: number; variance_pct: number };
  currency: string;
}

const money = (minor: number, currency: string) =>
  new Intl.NumberFormat("en-GB", { style: "currency", currency, maximumFractionDigits: 0 }).format(minor / 100);

/**
 * What finance should look at, without anyone having to ask: material budget variances, months
 * that break trend, margin moving, cash runway, data that is stale, unmapped or unconverted. Every
 * insight carries the numbers it came from, so it can be checked rather than trusted.
 */
export function insights(input: InsightInput): Insight[] {
  const out: Insight[] = [];
  const { actual, actualPeriods: periods, currency } = input;
  const row = (rows: StatementRow[], key: string) => rows.find((r) => r.key === key);
  const latest = periods[periods.length - 1];
  if (!latest) {
    out.push({ id: "no-actuals", severity: "info", title: "No actuals loaded yet", detail: "Load a ledger or management accounts export to see statements and insights.", view: "data" });
    return out;
  }
  const behind = periodRange(latest, input.today.slice(0, 7)).length - 1;
  if (behind > 2) out.push({ id: "stale", severity: "warn", title: `Actuals stop at ${latest}`, detail: `The latest loaded month is ${behind} months behind today. Load the recent months before relying on these numbers.`, view: "data" });
  if (input.unmapped.lines > 0) {
    const share = input.unmapped.total_minor ? Math.abs(input.unmapped.amount_minor) / input.unmapped.total_minor : 0;
    out.push({
      id: "unmapped",
      severity: share > 0.01 ? "warn" : "info",
      title: `${input.unmapped.lines} account${input.unmapped.lines === 1 ? "" : "s"} not mapped`,
      detail: `${money(input.unmapped.amount_minor, currency)} sits in Unmapped (${(share * 100).toFixed(1)}% of activity). Map them once and every later load uses the mapping.`,
      view: "data",
      amount_minor: input.unmapped.amount_minor,
    });
  }
  for (const issue of input.fxIssues) {
    out.push({ id: `fx-${issue.currency}-${issue.period}`, severity: "critical", title: `No ${issue.currency} rate for ${issue.period}`, detail: `${issue.currency} amounts for ${issue.period} are left out of the group totals until a rate is set.`, view: "data", amount_minor: issue.amount_minor });
  }
  if (input.budget) {
    const ytd = periods.filter((p) => p.slice(0, 4) === latest.slice(0, 4));
    const variance = budgetVsActual(actual, input.budget.rows, ytd);
    for (const v of variance) {
      if (v.kind !== "line" && v.kind !== "total") continue;
      const material = Math.abs(v.variance) >= input.thresholds.variance_abs_minor && (v.variance_pct === null || Math.abs(v.variance_pct) >= input.thresholds.variance_pct);
      if (!material || v.favourable === null) continue;
      out.push({
        id: `var-${v.key}`,
        severity: v.favourable ? "info" : Math.abs(v.variance_pct ?? 100) >= input.thresholds.variance_pct * 2 ? "critical" : "warn",
        title: `${v.label} ${v.favourable ? "ahead of" : "behind"} ${input.budget.name} year to date`,
        detail: `${money(v.actual, currency)} actual against ${money(v.budget, currency)} budgeted, ${v.variance > 0 ? "+" : ""}${money(v.variance, currency)}${v.variance_pct !== null ? ` (${v.variance_pct > 0 ? "+" : ""}${v.variance_pct}%)` : ""}.`,
        view: "variance",
        amount_minor: v.variance,
      });
    }
  } else {
    out.push({ id: "no-budget", severity: "info", title: "No approved budget to compare against", detail: "Load a budget and approve it to get variance analysis on every view.", view: "versions" });
  }
  if (periods.length >= 4) {
    const prior = periods.slice(-4, -1);
    for (const r of actual.filter((x) => x.kind === "line" && x.type !== "unmapped")) {
      const now = r.values[latest] ?? 0;
      const avg = prior.reduce((a, p) => a + (r.values[p] ?? 0), 0) / prior.length;
      if (Math.abs(avg) < 1) continue;
      const change = (now - avg) / Math.abs(avg);
      if (Math.abs(change) >= 0.25 && Math.abs(now - avg) >= input.thresholds.variance_abs_minor) {
        out.push({ id: `trend-${r.key}`, severity: "warn", title: `${r.label} ${change > 0 ? "jumped" : "dropped"} in ${latest}`, detail: `${money(now, currency)} against a ${money(Math.round(avg), currency)} average for the three months before (${change > 0 ? "+" : ""}${Math.round(change * 100)}%).`, view: "statements", amount_minor: Math.round(now - avg) });
      }
    }
    const revenue = row(actual, "total_revenue");
    const gross = row(actual, "gross_profit");
    if (revenue && gross) {
      const margin = (p: string) => ((revenue.values[p] ?? 0) === 0 ? null : (gross.values[p] ?? 0) / (revenue.values[p] ?? 1));
      const nowM = margin(latest);
      const priorMs = prior.map(margin).filter((m): m is number => m !== null);
      if (nowM !== null && priorMs.length) {
        const avgM = priorMs.reduce((a, b) => a + b, 0) / priorMs.length;
        if (Math.abs(nowM - avgM) >= 0.03) out.push({ id: "margin", severity: nowM < avgM ? "warn" : "info", title: `Gross margin ${nowM < avgM ? "fell" : "rose"} to ${(nowM * 100).toFixed(1)}%`, detail: `Against ${(avgM * 100).toFixed(1)}% on average over the previous three months.`, view: "statements" });
      }
    }
  }
  const net = row(actual, "net_profit");
  if (net && input.cashBalance != null) {
    const recent = periods.slice(-3);
    const burn = -recent.reduce((a, p) => a + (net.values[p] ?? 0), 0) / recent.length;
    if (burn > 0) {
      const runway = input.cashBalance / burn;
      out.push({ id: "runway", severity: runway < 6 ? "critical" : runway < 12 ? "warn" : "info", title: `${runway.toFixed(1)} months of cash runway`, detail: `${money(input.cashBalance, currency)} in the bank against an average monthly loss of ${money(Math.round(burn), currency)} over the last ${recent.length} months.`, view: "forecast" });
    }
  }
  const order = { critical: 0, warn: 1, info: 2 };
  return out.sort((a, b) => order[a.severity] - order[b.severity] || Math.abs(b.amount_minor ?? 0) - Math.abs(a.amount_minor ?? 0));
}
