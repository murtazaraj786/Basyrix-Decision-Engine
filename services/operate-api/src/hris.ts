/**
 * HR system import: turns an HRIS export (Workday, BambooHR, Personio, SAP SuccessFactors, a
 * spreadsheet) into joiner, mover and leaver cases. Only references, dates, manager references and
 * a role profile are read: names, pay and personal details are never stored. The export can only
 * establish what the HR system knows, so everything else (right to work, equipment, access
 * removal) stays on the case as an explicit missing item for people to evidence. Nothing here
 * writes back to the HR system or changes anyone's access.
 */
import { findColumn, parseCsv, type Table } from "./csv";

export type JmlKind = "joiner-onboarding" | "mover-transfer" | "leaver-offboarding";

export interface HrisCandidate {
  kind: JmlKind;
  employee_ref: string;
  date: string;
  title: string;
  facts: Record<string, unknown>;
}

export interface HrisSkip {
  row: number;
  employee_ref?: string;
  reason: string;
}

export interface HrisPlan {
  candidates: HrisCandidate[];
  skipped: HrisSkip[];
  columns: Record<string, string | null>;
}

const REF = /^[A-Za-z0-9_.:\/#-]{1,128}$/;
const COLS = {
  id: ["employee id", "employee ref", "employee reference", "employee number", "worker id", "person id", "staff id", "payroll id", "id"],
  event: ["event", "event type", "action", "change type", "lifecycle event", "reason"],
  date: ["effective date", "event date", "change date", "date"],
  start: ["start date", "hire date", "joining date", "join date"],
  end: ["termination date", "last day", "last working day", "leaving date", "end date", "leave date"],
  manager: ["manager id", "manager ref", "line manager id", "manager", "line manager"],
  oldManager: ["previous manager", "old manager", "previous manager id", "old manager id"],
  newManager: ["new manager", "new manager id"],
  role: ["new role", "new job", "new position", "job code", "role", "job title", "position", "job"],
  privileged: ["privileged access", "admin access"],
} as const;

function kindOf(raw: string): JmlKind | null {
  const e = raw.toLowerCase();
  if (/(terminat|resign|leaver|exit|depart|dismiss|retire|offboard|leave)/.test(e)) return "leaver-offboarding";
  if (/(transfer|move|mover|promot|reassign|change|demot|secondment)/.test(e)) return "mover-transfer";
  if (/(hire|joiner|join|start|onboard|new)/.test(e)) return "joiner-onboarding";
  return null;
}

function isoDate(raw: string): string | null {
  const t = raw.trim();
  let m = /^(\d{4})-(\d{2})-(\d{2})/.exec(t);
  if (!m) {
    const uk = /^(\d{1,2})[\/.](\d{1,2})[\/.](\d{4})$/.exec(t);
    if (uk) m = [t, uk[3], uk[2].padStart(2, "0"), uk[1].padStart(2, "0")] as unknown as RegExpExecArray;
  }
  if (!m) return null;
  const s = `${m[1]}-${m[2]}-${m[3]}`;
  return Number.isFinite(Date.parse(s)) && new Date(s).toISOString().slice(0, 10) === s ? s : null;
}

const profile = (raw: string) => raw.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 100);
const yes = (raw: string) => /^(true|yes|y|1)$/i.test(raw.trim());

/** Events more than this far back or ahead are history or too early to act on. */
export const WINDOW = { back: 30, ahead: 90 };

export function planHrisImport(csv: string, now: string, maxRows = 500): HrisPlan {
  return planHrisTable(parseCsv(csv), now, maxRows);
}

export function planHrisTable(t: Table, now: string, maxRows = 500): HrisPlan {
  const at = (names: readonly string[]) => findColumn(t.headers, [...names]);
  const c = { id: at(COLS.id), event: at(COLS.event), date: at(COLS.date), start: at(COLS.start), end: at(COLS.end), manager: at(COLS.manager), oldManager: at(COLS.oldManager), newManager: at(COLS.newManager), role: at(COLS.role), privileged: at(COLS.privileged) };
  const columns = Object.fromEntries(Object.entries(c).map(([k, i]) => [k, i >= 0 ? t.headers[i] : null]));
  const plan: HrisPlan = { candidates: [], skipped: [], columns };
  if (c.id < 0) {
    plan.skipped.push({ row: 0, reason: "No employee reference column found. Use a header such as Employee ID." });
    return plan;
  }
  if (c.event < 0 && c.start < 0 && c.end < 0) {
    plan.skipped.push({ row: 0, reason: "No event column or start/termination date column found." });
    return plan;
  }
  const today = Date.parse(now.slice(0, 10));
  t.rows.slice(0, maxRows).forEach((r, i) => {
    const row = i + 2;
    const get = (idx: number) => (idx >= 0 ? (r[idx] ?? "").trim() : "");
    const ref = get(c.id);
    if (!REF.test(ref)) return void plan.skipped.push({ row, reason: "Employee reference missing or has unsupported characters." });
    let kind: JmlKind | null = null;
    let dateRaw = "";
    if (c.event >= 0 && get(c.event)) {
      kind = kindOf(get(c.event));
      dateRaw = get(c.date) || (kind === "joiner-onboarding" ? get(c.start) : kind === "leaver-offboarding" ? get(c.end) : "");
    } else if (get(c.end)) {
      kind = "leaver-offboarding";
      dateRaw = get(c.end);
    } else if (get(c.start)) {
      kind = "joiner-onboarding";
      dateRaw = get(c.start);
    }
    if (!kind) return void plan.skipped.push({ row, employee_ref: ref, reason: "Event is not a joiner, mover or leaver." });
    const date = isoDate(dateRaw);
    if (!date) return void plan.skipped.push({ row, employee_ref: ref, reason: "Effective date missing or not a valid date." });
    const offset = (Date.parse(date) - today) / 86400000;
    if (offset < -WINDOW.back) return void plan.skipped.push({ row, employee_ref: ref, reason: `Dated ${Math.round(-offset)} days ago, outside the ${WINDOW.back}-day window.` });
    if (offset > WINDOW.ahead) return void plan.skipped.push({ row, employee_ref: ref, reason: `Dated ${Math.round(offset)} days ahead, outside the ${WINDOW.ahead}-day window.` });
    const manager = get(c.manager);
    const facts: Record<string, unknown> = { employee_ref: ref };
    const set = (k: string, v: unknown) => void (v !== "" && v !== undefined && (facts[k] = v));
    const mgr = REF.test(manager) ? manager : "";
    if (kind === "joiner-onboarding") {
      set("start_date", date);
      set("manager_ref", mgr);
      set("access_profile", profile(get(c.role)));
    } else if (kind === "leaver-offboarding") {
      set("last_day", date);
      set("manager_ref", mgr);
      if (c.privileged >= 0 && get(c.privileged)) set("privileged_access", yes(get(c.privileged)));
    } else {
      const nm = get(c.newManager) || manager;
      set("effective_date", date);
      set("old_manager_ref", REF.test(get(c.oldManager)) ? get(c.oldManager) : "");
      set("new_manager_ref", REF.test(nm) ? nm : "");
      set("new_access_profile", profile(get(c.role)));
      if (c.privileged >= 0 && get(c.privileged)) set("privileged_access", yes(get(c.privileged)));
    }
    plan.candidates.push({ kind, employee_ref: ref, date, title: `${{ "joiner-onboarding": "Joiner", "mover-transfer": "Mover", "leaver-offboarding": "Leaver" }[kind]} ${ref}`, facts });
  });
  if (t.rows.length > maxRows) plan.skipped.push({ row: maxRows + 2, reason: `Only the first ${maxRows} rows were read. Split the file.` });
  return plan;
}
