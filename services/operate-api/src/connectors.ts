/**
 * HR system adapters. Each takes the JSON a system's API returns and normalises it into the rows the
 * HR import already understands (hris.ts), so every system shares one pipeline: preview, de-duplicate,
 * raise cases, show what the HR system cannot confirm. Adapters are pure: no network calls, no
 * credentials, nothing written back. Field names follow each vendor's published API shape and have
 * not been run against a live tenant, so each mapping can be overridden per request.
 *
 * Live pulls need a customer-registered app and secrets (SuccessFactors OAuth, Sage HR API key,
 * Salesforce connected app) and are not part of this module.
 */
import type { Table } from "./csv";

export const SYSTEMS = ["sap-successfactors", "sage-hr", "salesforce"] as const;
export type HrSystem = (typeof SYSTEMS)[number];

const HEADERS = ["Employee ID", "Event", "Effective Date", "Manager ID", "Previous Manager", "Job Title", "Privileged Access"];
type Rec = Record<string, unknown>;
const str = (v: unknown) => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");

/** SuccessFactors OData v2 dates arrive as "/Date(1730000000000)/"; Salesforce and Sage send ISO text. */
export function toIsoDate(v: unknown): string {
  const s = str(v);
  const m = /\/Date\((-?\d+)(?:[+-]\d+)?\)\//.exec(s);
  if (m) return new Date(Number(m[1])).toISOString().slice(0, 10);
  return /^\d{4}-\d{2}-\d{2}/.test(s) ? s.slice(0, 10) : "";
}

/** Unwraps OData ({d:{results}}), Salesforce ({records}) and plain arrays ({data}/[...]). */
export function records(payload: unknown): Rec[] {
  const p = payload as Rec | Rec[] | null;
  if (Array.isArray(p)) return p as Rec[];
  if (!p || typeof p !== "object") return [];
  const d = (p.d ?? p) as Rec;
  for (const k of ["results", "records", "data", "employees", "value"]) if (Array.isArray(d[k])) return d[k] as Rec[];
  return [];
}

const get = (r: Rec, path: string): unknown => path.split(".").reduce<unknown>((o, k) => (o && typeof o === "object" ? (o as Rec)[k] : undefined), r);
const first = (r: Rec, paths: string[]) => paths.map((p) => get(r, p)).find((v) => v !== undefined && v !== null && v !== "");

/** EmpJob event reasons (SuccessFactors picklist codes are tenant-configurable, so match loosely). */
function sapEvent(r: Rec): string {
  const e = `${str(first(r, ["eventReason", "event", "eventNav.externalCode"]))}`.toLowerCase();
  if (/^(hir|new|rehire)|hire/.test(e)) return "Hire";
  if (/(term|resign|retire|dismiss|exit|end)/.test(e)) return "Termination";
  if (/(trn|transfer|promot|datachg|job|manager|position|reorg)/.test(e)) return "Transfer";
  return "";
}

/** Maps a vendor payload to the import table. Returns the table and notes about what could not be derived. */
export function normalise(system: HrSystem, payload: unknown, override: Record<string, string> = {}): { table: Table; notes: string[] } {
  const rows: string[][] = [];
  const notes: string[] = [];
  const pick = (r: Rec, key: string, defaults: string[]) => first(r, override[key] ? [override[key]] : defaults);
  const list = records(payload);
  if (!list.length) notes.push("No records found in the payload.");
  for (const r of list) {
    if (system === "sap-successfactors") {
      // EmpJob: userId, startDate (effective), managerId, jobCode, eventReason. EmpEmployment.endDate marks leavers.
      const end = toIsoDate(pick(r, "end", ["endDate", "terminationDate", "employmentNav.endDate"]));
      const ev = end ? "Termination" : sapEvent(r);
      const date = end || toIsoDate(pick(r, "date", ["startDate", "effectiveStartDate"]));
      rows.push([str(pick(r, "id", ["userId", "personIdExternal"])), ev, date, str(pick(r, "manager", ["managerId", "manager"])), str(pick(r, "previous_manager", ["previousManagerId"])), str(pick(r, "role", ["jobCode", "position", "jobTitle"])), ""]);
    } else if (system === "sage-hr") {
      // Sage HR: /employees (employment_start_date, reports_to_employee_id, position) and /terminated-employees (termination_date).
      const end = toIsoDate(pick(r, "end", ["termination_date", "employment_end_date"]));
      const date = end || toIsoDate(pick(r, "date", ["employment_start_date", "start_date"]));
      rows.push([str(pick(r, "id", ["id", "employee_id"])), end ? "Termination" : date ? "Hire" : "", date, str(pick(r, "manager", ["reports_to_employee_id", "manager_id"])), "", str(pick(r, "role", ["position", "position_name", "job_title"])), ""]);
    } else {
      // Salesforce holds user records, not HR events. A new active user is a joiner and a deactivated user a leaver;
      // movers cannot be derived from a snapshot, so supply an event field via the mapping or use a history export.
      const explicit = str(pick(r, "event", ["Event__c"]));
      const active = get(r, "IsActive");
      const created = toIsoDate(pick(r, "start", ["Start_Date__c", "CreatedDate"]));
      const modified = toIsoDate(pick(r, "end", ["End_Date__c", "LastModifiedDate"]));
      const ev = explicit || (active === false ? "Termination" : created ? "Hire" : "");
      const date = toIsoDate(pick(r, "date", ["Effective_Date__c"])) || (ev === "Termination" ? modified : created);
      rows.push([str(pick(r, "id", ["EmployeeNumber", "Employee_Id__c", "Id"])), ev, date, str(pick(r, "manager", ["ManagerId", "Manager__c"])), "", str(pick(r, "role", ["Title", "Job_Title__c"])), ""]);
    }
  }
  if (system === "salesforce") notes.push("Salesforce holds user records, not HR events: joiners and leavers come from user creation and deactivation, and movers need an event field.");
  return { table: { headers: HEADERS, rows }, notes };
}
