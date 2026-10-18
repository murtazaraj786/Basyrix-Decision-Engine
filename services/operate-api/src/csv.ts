/**
 * Tolerant CSV reading for files people actually export: Excel "Save as CSV", accounting-package
 * reports, BOM-prefixed UTF-8, semicolon-separated European exports, quoted fields with embedded
 * commas and newlines. Postel's law: accept loose input here so every later stage can be strict.
 */

export interface Table {
  headers: string[];
  rows: string[][];
}

/** Picks the delimiter that splits the header line into the most columns. */
function detectDelimiter(firstLine: string): string {
  let best = ",";
  let bestCount = 0;
  for (const d of [",", ";", "\t", "|"]) {
    const count = firstLine.split(d).length;
    if (count > bestCount) {
      best = d;
      bestCount = count;
    }
  }
  return best;
}

export function parseCsv(input: string): Table {
  const text = input.replace(/^﻿/, "");
  const firstLine = text.slice(0, text.search(/\r?\n/) === -1 ? text.length : text.search(/\r?\n/));
  const delimiter = detectDelimiter(firstLine);
  const records: string[][] = [];
  let field = "";
  let record: string[] = [];
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += ch;
      continue;
    }
    if (ch === '"' && field === "") quoted = true;
    else if (ch === delimiter) {
      record.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      record.push(field);
      field = "";
      if (record.some((v) => v.trim() !== "")) records.push(record);
      record = [];
    } else field += ch;
  }
  record.push(field);
  if (record.some((v) => v.trim() !== "")) records.push(record);
  const [headerRow = [], ...rows] = records;
  return { headers: headerRow.map((h) => h.trim()), rows: rows.map((r) => r.map((v) => v.trim())) };
}

/** Lower-cased, punctuation-free header for matching ("Account Code" -> "account code"). */
export function normaliseHeader(header: string): string {
  return header.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

/** Index of the first header matching any of the candidate names, or -1. */
export function findColumn(headers: string[], candidates: string[]): number {
  const norm = headers.map(normaliseHeader);
  for (const c of candidates) {
    const i = norm.indexOf(c);
    if (i !== -1) return i;
  }
  for (const c of candidates) {
    const i = norm.findIndex((h) => h.split(" ").includes(c) || h.startsWith(c + " "));
    if (i !== -1) return i;
  }
  return -1;
}

const MONTHS: Record<string, number> = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, sept: 9, oct: 10, nov: 11, dec: 12 };

/**
 * A period as "YYYY-MM" from the shapes finance exports use: 2026-03, 2026-03-31, 03/2026,
 * 31/03/2026 (UK day-first), Mar-26, March 2026, 2026M03, Excel serial dates. Null when unsure:
 * a guessed period would put money in the wrong month without anyone noticing.
 */
export function normalisePeriod(raw: string): string | null {
  const v = raw.trim();
  if (!v) return null;
  const pad = (n: number) => String(n).padStart(2, "0");
  const ok = (y: number, m: number) => (y >= 1990 && y <= 2100 && m >= 1 && m <= 12 ? `${y}-${pad(m)}` : null);
  let m: RegExpMatchArray | null;
  if ((m = v.match(/^(\d{4})[-/.](\d{1,2})(?:[-/.](\d{1,2}))?(?:[T ].*)?$/))) return ok(+m[1], +m[2]);
  if ((m = v.match(/^(\d{4})\s*[mp](\d{1,2})$/i))) return ok(+m[1], +m[2]);
  if ((m = v.match(/^(\d{1,2})[-/.](\d{4})$/))) return ok(+m[2], +m[1]);
  if ((m = v.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$/))) return ok(+m[3], +m[2]);
  if ((m = v.match(/^([a-z]{3,9})[\s\-/.']*(\d{2}|\d{4})$/i))) {
    const month = MONTHS[m[1].toLowerCase().slice(0, 3)];
    if (!month) return null;
    const year = m[2].length === 2 ? 2000 + +m[2] : +m[2];
    return ok(year, month);
  }
  if ((m = v.match(/^(\d{5})$/))) {
    // Excel serial date (days since 1899-12-30).
    const d = new Date(Date.UTC(1899, 11, 30) + +m[1] * 86400000);
    return ok(d.getUTCFullYear(), d.getUTCMonth() + 1);
  }
  return null;
}

/**
 * Money to integer minor units (pence/cents). Accepts "1,234.56", "(1,234.56)" and "-1234.56",
 * a trailing minus, currency symbols and codes, "1.234,56" (European) and "CR"/"DR" suffixes.
 * Null when the text is not a number, never NaN and never a silently truncated value.
 */
export function parseMoney(raw: string): number | null {
  let v = raw.trim();
  if (!v || v === "-") return null;
  let negative = false;
  if (/^\(.*\)$/.test(v)) {
    negative = true;
    v = v.slice(1, -1);
  }
  if (/\s*cr$/i.test(v)) {
    negative = !negative;
    v = v.replace(/\s*cr$/i, "");
  }
  v = v.replace(/\s*dr$/i, "");
  v = v.replace(/[£$€¥]|\b(GBP|USD|EUR|JPY|CHF|AUD|CAD)\b/gi, "").trim();
  if (v.endsWith("-")) {
    negative = !negative;
    v = v.slice(0, -1);
  }
  if (v.startsWith("-")) {
    negative = !negative;
    v = v.slice(1);
  }
  v = v.replace(/\s/g, "");
  if (/^\d{1,3}(\.\d{3})+(,\d+)?$/.test(v) || /^\d+,\d{1,2}$/.test(v)) v = v.replace(/\./g, "").replace(",", ".");
  else v = v.replace(/,/g, "");
  if (!/^\d+(\.\d+)?$/.test(v)) return null;
  const minor = Math.round(Number(v) * 100);
  if (!Number.isSafeInteger(minor)) return null;
  return negative ? -minor : minor;
}
