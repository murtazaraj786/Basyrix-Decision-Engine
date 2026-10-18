/**
 * Data quality: profile any table someone loads (or a ledger already loaded), compare it with the
 * last profile of the same dataset, and say plainly what got worse. The checks data teams run by
 * hand before a board pack goes out: is it fresh, did the columns change, are keys unique, did the
 * row count or null rate jump.
 */
import { parseCsv, parseMoney, normalisePeriod } from "./csv";

export type ColumnType = "number" | "date" | "text" | "boolean" | "empty";

export interface ColumnProfile {
  name: string;
  type: ColumnType;
  null_pct: number;
  distinct: number;
  sample: string[];
  min?: number;
  max?: number;
}

export interface Profile {
  rows: number;
  columns: ColumnProfile[];
  duplicate_rows: number;
  /** Latest date found in any date column, ISO date, or null. */
  latest_date: string | null;
}

const BOOL = /^(true|false|yes|no|y|n|0|1)$/i;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}/;
const DMY = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$/;

function asDate(v: string): string | null {
  if (ISO_DATE.test(v) && Number.isFinite(Date.parse(v.slice(0, 10)))) return v.slice(0, 10);
  const m = v.match(DMY);
  if (m) {
    const iso = `${m[3]}-${m[2].padStart(2, "0")}-${m[1].padStart(2, "0")}`;
    return Number.isFinite(Date.parse(iso)) ? iso : null;
  }
  const p = normalisePeriod(v);
  return p && !/^\d+$/.test(v) ? `${p}-01` : null;
}

export function profileTable(headers: string[], rows: string[][]): Profile {
  const columns: ColumnProfile[] = headers.map((name, i) => {
    const values = rows.map((r) => (r[i] ?? "").trim());
    const filled = values.filter((v) => v !== "");
    const counts = { number: 0, date: 0, boolean: 0 };
    let min = Infinity;
    let max = -Infinity;
    for (const v of filled) {
      if (asDate(v)) counts.date++;
      else if (BOOL.test(v) && !/^[01]$/.test(v)) counts.boolean++;
      const n = parseMoney(v);
      if (n !== null && !asDate(v)) {
        counts.number++;
        min = Math.min(min, n / 100);
        max = Math.max(max, n / 100);
      }
    }
    const share = (n: number) => (filled.length ? n / filled.length : 0);
    const type: ColumnType = !filled.length ? "empty" : share(counts.date) >= 0.9 ? "date" : share(counts.number) >= 0.9 ? "number" : share(counts.boolean) >= 0.9 ? "boolean" : "text";
    const col: ColumnProfile = {
      name,
      type,
      null_pct: rows.length ? Math.round(((rows.length - filled.length) / rows.length) * 1000) / 10 : 0,
      distinct: new Set(filled).size,
      sample: [...new Set(filled)].slice(0, 3),
    };
    if (type === "number") {
      col.min = min;
      col.max = max;
    }
    return col;
  });
  const seen = new Set<string>();
  let dup = 0;
  for (const r of rows) {
    const k = JSON.stringify(r);
    if (seen.has(k)) dup++;
    seen.add(k);
  }
  let latest: string | null = null;
  columns.forEach((c, i) => {
    if (c.type !== "date") return;
    for (const r of rows) {
      const d = asDate((r[i] ?? "").trim());
      if (d && d <= "2100-01-01" && (!latest || d > latest)) latest = d;
    }
  });
  return { rows: rows.length, columns, duplicate_rows: dup, latest_date: latest };
}

export function profileCsv(csv: string): Profile {
  const { headers, rows } = parseCsv(csv);
  return profileTable(headers, rows);
}

export interface Expectations {
  /** Data older than this many days is stale. */
  freshness_days?: number;
  /** Columns that must be present. */
  required_columns?: string[];
  /** Columns whose values must be unique (e.g. invoice number). */
  unique_columns?: string[];
  /** Maximum allowed null percent per column, default 20. */
  max_null_pct?: number;
}

export interface Finding {
  check: string;
  severity: "info" | "warn" | "critical";
  detail: string;
}

export interface QualityResult {
  score: number;
  status: "pass" | "warn" | "fail";
  findings: Finding[];
}

/**
 * Scores a profile against expectations and the previous profile. Starts at 100, takes points off
 * per finding, and fails on anything critical so a broken feed opens a case rather than a chart.
 */
export function assessQuality(
  profile: Profile,
  table: { headers: string[]; rows: string[][] } | null,
  expect: Expectations,
  previous: Profile | null,
  today: string
): QualityResult {
  const findings: Finding[] = [];
  const names = new Set(profile.columns.map((c) => c.name.toLowerCase()));
  if (profile.rows === 0) findings.push({ check: "rows", severity: "critical", detail: "The dataset has no rows." });
  for (const req of expect.required_columns ?? []) {
    if (!names.has(req.toLowerCase())) findings.push({ check: "schema", severity: "critical", detail: `Required column "${req}" is missing.` });
  }
  if (table) {
    for (const u of expect.unique_columns ?? []) {
      const i = table.headers.findIndex((h) => h.toLowerCase() === u.toLowerCase());
      if (i === -1) continue;
      const seen = new Map<string, number>();
      for (const r of table.rows) {
        const v = (r[i] ?? "").trim();
        if (v) seen.set(v, (seen.get(v) ?? 0) + 1);
      }
      const dups = [...seen.entries()].filter(([, n]) => n > 1);
      if (dups.length) findings.push({ check: "unique", severity: "critical", detail: `${dups.length} duplicate value${dups.length === 1 ? "" : "s"} in "${u}", for example ${dups.slice(0, 3).map(([v]) => `"${v}"`).join(", ")}.` });
    }
  }
  if (profile.duplicate_rows > 0) findings.push({ check: "duplicates", severity: "warn", detail: `${profile.duplicate_rows} row${profile.duplicate_rows === 1 ? " is an exact duplicate" : "s are exact duplicates"}.` });
  const maxNull = expect.max_null_pct ?? 20;
  for (const c of profile.columns) {
    if (c.type === "empty") findings.push({ check: "nulls", severity: "warn", detail: `Column "${c.name}" is empty.` });
    else if (c.null_pct > maxNull) findings.push({ check: "nulls", severity: "warn", detail: `Column "${c.name}" is ${c.null_pct}% blank (limit ${maxNull}%).` });
  }
  if (expect.freshness_days != null) {
    if (!profile.latest_date) findings.push({ check: "freshness", severity: "warn", detail: "No date column found, so freshness cannot be checked." });
    else {
      const age = Math.floor((Date.parse(today) - Date.parse(profile.latest_date)) / 86400000);
      if (age > expect.freshness_days) findings.push({ check: "freshness", severity: "critical", detail: `Latest record is ${age} days old (limit ${expect.freshness_days}).` });
    }
  }
  if (previous) {
    const before = new Map(previous.columns.map((c) => [c.name.toLowerCase(), c]));
    const now = new Map(profile.columns.map((c) => [c.name.toLowerCase(), c]));
    const removed = [...before.keys()].filter((k) => !now.has(k));
    const added = [...now.keys()].filter((k) => !before.has(k));
    if (removed.length) findings.push({ check: "drift", severity: "critical", detail: `Columns removed since the last load: ${removed.map((k) => before.get(k)!.name).join(", ")}.` });
    if (added.length) findings.push({ check: "drift", severity: "info", detail: `New columns since the last load: ${added.map((k) => now.get(k)!.name).join(", ")}.` });
    for (const [k, c] of now) {
      const p = before.get(k);
      if (!p) continue;
      if (p.type !== c.type && p.type !== "empty" && c.type !== "empty") findings.push({ check: "drift", severity: "warn", detail: `"${c.name}" changed from ${p.type} to ${c.type}.` });
      if (c.null_pct - p.null_pct >= 10) findings.push({ check: "drift", severity: "warn", detail: `"${c.name}" went from ${p.null_pct}% to ${c.null_pct}% blank.` });
    }
    if (previous.rows > 0) {
      const change = (profile.rows - previous.rows) / previous.rows;
      if (Math.abs(change) >= 0.5) findings.push({ check: "volume", severity: change < 0 ? "critical" : "warn", detail: `Row count ${change < 0 ? "fell" : "rose"} ${Math.round(Math.abs(change) * 100)}% (${previous.rows} to ${profile.rows}).` });
    }
  }
  const cost = { critical: 25, warn: 8, info: 0 };
  const score = Math.max(0, 100 - findings.reduce((a, f) => a + cost[f.severity], 0));
  const status = findings.some((f) => f.severity === "critical") ? "fail" : findings.some((f) => f.severity === "warn") ? "warn" : "pass";
  const order = { critical: 0, warn: 1, info: 2 };
  return { score, status, findings: findings.sort((a, b) => order[a.severity] - order[b.severity]) };
}
