import type { Condition, DetectionSpec, Scalar } from "../schemas/detection-spec.ts";

// Reference interpreter: runs a spec's logic over synthetic events with the
// IR's own semantics (string compares are case-insensitive). It proves the
// *logic* independent of any SIEM, mirroring the VALIDATION.kql pattern.

type Ev = Record<string, unknown>;
const lc = (v: unknown) => (typeof v === "string" ? v.toLowerCase() : v);
const empty = (v: unknown) => v === undefined || v === null || v === "";

export function evalCondition(c: Condition, ev: Ev): boolean {
  if ("all" in c) return c.all.every((x) => evalCondition(x, ev));
  if ("any" in c) return c.any.some((x) => evalCondition(x, ev));
  if ("not" in c) return !evalCondition(c.not, ev);
  const v = lc(ev[c.field]);
  const vals = (Array.isArray(c.value) ? c.value : [c.value]).map(lc) as Scalar[];
  switch (c.op) {
    case "exists": return !empty(ev[c.field]);
    case "eq": return v === vals[0];
    case "ne": return v !== vals[0];
    case "in": return vals.includes(v as Scalar);
    case "contains": return typeof v === "string" && vals.some((x) => v.includes(String(x)));
    case "startswith": return typeof v === "string" && vals.some((x) => v.startsWith(String(x)));
    case "endswith": return typeof v === "string" && vals.some((x) => v.endsWith(String(x)));
    case "regex": return typeof v === "string" && new RegExp(String(c.value), "i").test(v);
    case "gt": return Number(v) > Number(vals[0]);
    case "gte": return Number(v) >= Number(vals[0]);
    case "lt": return Number(v) < Number(vals[0]);
    case "lte": return Number(v) <= Number(vals[0]);
  }
}

const WINDOW_S = (w: string) => Number(w.slice(0, -1)) * { m: 60, h: 3600, d: 86400 }[w.slice(-1) as "m" | "h" | "d"];

export function fires(spec: DetectionSpec, events: Ev[]): boolean {
  const hit = events.filter((e) => evalCondition(spec.logic.where, e));
  if (spec.logic.kind === "match") return hit.length > 0;
  const l = spec.logic;
  const win = WINDOW_S(l.window);
  const groups = new Map<string, Ev[]>();
  for (const e of hit) {
    const k = JSON.stringify(l.group_by.map((g) => lc(e[g])));
    (groups.get(k) ?? groups.set(k, []).get(k)!).push(e);
  }
  for (const evs of groups.values()) {
    for (const start of evs) {
      const t0 = Number(start.t ?? 0);
      const inWin = evs.filter((e) => Number(e.t ?? 0) >= t0 && Number(e.t ?? 0) < t0 + win);
      const m = l.measure.fn === "count"
        ? inWin.length
        : new Set(inWin.map((e) => lc(e[l.measure.field!]))).size;
      if (l.op === "gte" ? m >= l.value : m > l.value) return true;
    }
  }
  return false;
}

export interface TestResult { name: string; expect: string; got: string; pass: boolean }
export function runTests(spec: DetectionSpec): TestResult[] {
  return spec.tests.map((t) => {
    const got = fires(spec, t.events) ? "fire" : "suppress";
    return { name: t.name, expect: t.expect, got, pass: got === t.expect };
  });
}
