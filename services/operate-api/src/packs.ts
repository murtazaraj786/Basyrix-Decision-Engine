/**
 * Operations packs: the repeatable back-office routines consultancies run as managed services
 * (finance operations, procurement, HR administration, customer operations), as governed cases.
 *
 * Extends the decision core from features/business-operations (PR 43) with the "Next" packs from
 * its blueprint. Same lifecycle for every pack: facts and evidence in, an evaluation that names what
 * is missing and why it needs review, approval by someone other than the evaluator, then a
 * proposal-only task with an idempotency key. Nothing here pays, signs, hires or dismisses anyone.
 * HR packs coordinate administration; they never score or decide about people.
 */
import { TransitionError } from "./change";

export type FieldType = "id" | "text" | "money" | "currency" | "bool" | "date" | "int" | "enum";

export interface Field {
  key: string;
  label: string;
  type: FieldType;
  options?: string[];
  optional?: boolean;
}

export interface Pack {
  id: string;
  name: string;
  domain: "finance" | "procurement" | "hr" | "customer" | "compliance";
  summary: string;
  fields: Field[];
  action: string;
  actionLabel: string;
  /** Plain-language reasons this case needs a reviewer to look harder. */
  rules: (facts: Record<string, unknown>, now: string) => string[];
}

const days = (from: string, to: string) => (Date.parse(to) - Date.parse(from)) / 86400000;
const f = (key: string, label: string, type: FieldType, extra: Partial<Field> = {}): Field => ({ key, label, type, ...extra });

export const PACKS: Pack[] = [
  {
    id: "invoice-review",
    name: "Invoice review",
    domain: "finance",
    summary: "Three-way match of invoice, purchase order and goods receipt before payment is prepared.",
    action: "prepare-payment-review",
    actionLabel: "Prepare payment review",
    fields: [
      f("supplier_id", "Supplier", "id"),
      f("invoice_id", "Invoice number", "id"),
      f("purchase_order_id", "Purchase order", "id"),
      f("invoice_minor", "Invoice amount", "money"),
      f("order_minor", "Order amount", "money"),
      f("received_minor", "Received amount", "money"),
      f("currency", "Currency", "currency"),
      f("duplicate", "Possible duplicate found", "bool"),
      f("bank_verified", "Supplier bank details verified", "bool"),
    ],
    rules: (x) => {
      const r: string[] = [];
      if (x.duplicate) r.push("Possible duplicate invoice");
      if (!x.bank_verified) r.push("Supplier bank details not verified");
      if (x.invoice_minor === 0) r.push("Zero-value invoice");
      if (x.invoice_minor !== x.order_minor || x.invoice_minor !== x.received_minor) r.push("Invoice, order and receipt amounts differ");
      return r;
    },
  },
  {
    id: "supplier-onboarding",
    name: "Supplier onboarding",
    domain: "procurement",
    summary: "Identity, bank, contract and due diligence checks before a supplier record is created.",
    action: "prepare-supplier-record",
    actionLabel: "Prepare supplier record",
    fields: [
      f("supplier_id", "Supplier", "id"),
      f("identity_verified", "Company identity verified", "bool"),
      f("bank_verified", "Bank details verified", "bool"),
      f("contract_reviewed", "Contract reviewed", "bool"),
      f("due_diligence", "Due diligence result", "enum", { options: ["clear", "review", "unknown"] }),
    ],
    rules: (x) => {
      const r: string[] = [];
      if (!x.identity_verified) r.push("Company identity not verified");
      if (!x.bank_verified) r.push("Bank details not verified");
      if (!x.contract_reviewed) r.push("Contract not reviewed");
      if (x.due_diligence !== "clear") r.push("Due diligence needs a specialist");
      return r;
    },
  },
  {
    id: "contract-renewal",
    name: "Contract renewal",
    domain: "procurement",
    summary: "Notice deadlines, utilisation and owner sign-off before a renewal is prepared.",
    action: "prepare-renewal-task",
    actionLabel: "Prepare renewal task",
    fields: [
      f("contract_id", "Contract", "id"),
      f("owner_id", "Contract owner", "id"),
      f("notice_deadline", "Notice deadline", "date"),
      f("annual_minor", "Annual value", "money"),
      f("currency", "Currency", "currency"),
      f("used_seats", "Seats in use", "int"),
      f("purchased_seats", "Seats purchased", "int"),
    ],
    rules: (x, now) => {
      const r: string[] = [];
      const used = Number(x.used_seats);
      const bought = Number(x.purchased_seats);
      if (bought <= 0) r.push("No seats purchased");
      else {
        if (used > bought) r.push("More seats in use than purchased");
        else if (used / bought < 0.6) r.push(`Only ${Math.round((used / bought) * 100)}% of seats used: review the tier before renewing`);
      }
      if (Date.parse(String(x.notice_deadline)) <= Date.parse(now)) r.push("Notice deadline has passed");
      else if (days(now, String(x.notice_deadline)) <= 14) r.push("Notice deadline is within 14 days");
      return r;
    },
  },
  {
    id: "month-end-close",
    name: "Month-end close",
    domain: "finance",
    summary: "The close checklist with evidence for each step before the period is signed off.",
    action: "prepare-close-signoff",
    actionLabel: "Prepare close sign-off",
    fields: [
      f("period", "Period (YYYY-MM)", "text"),
      f("bank_reconciled", "Bank reconciled", "bool"),
      f("receivables_reviewed", "Receivables aged and reviewed", "bool"),
      f("payables_reviewed", "Payables reviewed", "bool"),
      f("accruals_posted", "Accruals and prepayments posted", "bool"),
      f("payroll_posted", "Payroll journal posted", "bool"),
      f("variances_explained", "Material variances explained", "bool"),
    ],
    rules: (x) =>
      ([
        ["bank_reconciled", "Bank not reconciled"],
        ["receivables_reviewed", "Receivables not reviewed"],
        ["payables_reviewed", "Payables not reviewed"],
        ["accruals_posted", "Accruals not posted"],
        ["payroll_posted", "Payroll not posted"],
        ["variances_explained", "Variances not explained"],
      ] as const)
        .filter(([k]) => !x[k])
        .map(([, why]) => why),
  },
  {
    id: "joiner-onboarding",
    name: "Joiner onboarding",
    domain: "hr",
    summary: "Contract, right to work, equipment, accounts and training ready before a start date.",
    action: "prepare-onboarding-tasks",
    actionLabel: "Prepare onboarding tasks",
    fields: [
      f("employee_ref", "Employee reference", "id"),
      f("start_date", "Start date", "date"),
      f("manager_ref", "Manager", "id"),
      f("access_profile", "Role access profile", "id"),
      f("contract_signed", "Contract signed", "bool"),
      f("right_to_work_checked", "Right to work checked", "bool"),
      f("equipment_ordered", "Equipment ordered", "bool"),
      f("accounts_requested", "Accounts requested", "bool"),
      f("training_assigned", "Mandatory training assigned", "bool"),
    ],
    rules: (x, now) => {
      const r: string[] = [];
      if (!x.right_to_work_checked) r.push("Right to work not checked: this must be done before the first day");
      if (!x.contract_signed) r.push("Contract not signed");
      const left = days(now, String(x.start_date));
      const late = ["equipment_ordered", "accounts_requested", "training_assigned"].filter((k) => !x[k]);
      if (late.length && left <= 5) r.push(`${late.length} setup step${late.length === 1 ? "" : "s"} outstanding with ${Math.max(0, Math.ceil(left))} days to start`);
      return r;
    },
  },
  {
    id: "mover-transfer",
    name: "Mover transfer",
    domain: "hr",
    summary: "Role or team change: new access granted, old access removed on the effective date, no access carried over. Privileged access is checked by security.",
    action: "prepare-access-change",
    actionLabel: "Prepare access change",
    fields: [
      f("employee_ref", "Employee reference", "id"),
      f("effective_date", "Effective date", "date"),
      f("old_manager_ref", "Previous manager", "id"),
      f("new_manager_ref", "New manager", "id"),
      f("new_access_profile", "New role access profile", "id"),
      f("new_manager_approved", "New manager approved the access", "bool"),
      f("new_access_granted", "New access granted", "bool"),
      f("old_access_removed", "Previous role access removed", "bool"),
      f("privileged_access", "Held or will hold admin or privileged access", "bool"),
      f("retained_access_end", "End date for any access kept for handover", "date", { optional: true }),
      f("payroll_updated", "Payroll and cost centre updated", "bool"),
    ],
    rules: (x, now) => {
      const r: string[] = [];
      const due = Date.parse(now) > Date.parse(String(x.effective_date)) + 86400000;
      if (x.new_access_granted && !x.new_manager_approved) r.push("New access granted without the new manager's approval");
      if (due && !x.old_access_removed) {
        const end = x.retained_access_end ? Date.parse(String(x.retained_access_end)) : NaN;
        if (!Number.isFinite(end)) r.push("Previous role access still in place after the effective date with no end date");
        else if (end <= Date.parse(now)) r.push("Access kept for handover is past its end date");
        else if (end - Date.parse(String(x.effective_date)) > 30 * 86400000) r.push("Access kept for handover runs more than 30 days");
      }
      if (x.privileged_access) r.push("Privileged access: security must confirm the change and rotate shared secrets");
      if (x.old_manager_ref === x.new_manager_ref) r.push("Previous and new manager are the same: check this is a real move");
      if (due && !x.payroll_updated) r.push("Payroll and cost centre not updated");
      return r;
    },
  },
  {
    id: "leaver-offboarding",
    name: "Leaver offboarding",
    domain: "hr",
    summary: "Access revoked, equipment back and handover done by the last day. Privileged access is checked by security.",
    action: "prepare-access-revocation",
    actionLabel: "Prepare access revocation",
    fields: [
      f("employee_ref", "Employee reference", "id"),
      f("last_day", "Last working day", "date"),
      f("manager_ref", "Manager", "id"),
      f("privileged_access", "Holds admin or privileged access", "bool"),
      f("accounts_disabled", "Accounts disabled", "bool"),
      f("equipment_returned", "Equipment returned", "bool"),
      f("handover_done", "Knowledge handover done", "bool"),
      f("final_pay_confirmed", "Final pay confirmed with payroll", "bool"),
    ],
    rules: (x, now) => {
      const r: string[] = [];
      const past = Date.parse(now) > Date.parse(String(x.last_day)) + 86400000;
      if (past && !x.accounts_disabled) r.push("Accounts still active after the last day");
      if (x.privileged_access) r.push("Privileged access: security must confirm revocation and rotate shared secrets");
      if (past && !x.equipment_returned) r.push("Equipment not returned");
      if (!x.final_pay_confirmed) r.push("Final pay not confirmed");
      return r;
    },
  },
  {
    id: "policy-acknowledgement",
    name: "Policy acknowledgement",
    domain: "compliance",
    summary: "Track who has read and accepted a policy version by its due date.",
    action: "prepare-reminders",
    actionLabel: "Prepare reminders",
    fields: [
      f("policy_ref", "Policy", "id"),
      f("version", "Version", "text"),
      f("due", "Due date", "date"),
      f("assigned", "People assigned", "int"),
      f("acknowledged", "People acknowledged", "int"),
    ],
    rules: (x, now) => {
      const r: string[] = [];
      const assigned = Number(x.assigned);
      const done = Number(x.acknowledged);
      if (done > assigned) r.push("More acknowledgements than people assigned");
      const pct = assigned ? Math.round((done / assigned) * 100) : 0;
      if (pct < 100 && Date.parse(now) > Date.parse(String(x.due))) r.push(`Past due with ${pct}% acknowledged`);
      return r;
    },
  },
  {
    id: "customer-sla",
    name: "Customer SLA",
    domain: "customer",
    summary: "Response and resolution against the agreed service level, with escalation prepared before a breach.",
    action: "prepare-escalation",
    actionLabel: "Prepare escalation",
    fields: [
      f("case_ref", "Customer case", "id"),
      f("priority", "Priority", "enum", { options: ["p1", "p2", "p3", "p4"] }),
      f("opened_at", "Opened", "date"),
      f("responded", "First response sent", "bool"),
      f("resolved", "Resolved", "bool"),
    ],
    rules: (x, now) => {
      const r: string[] = [];
      const target: Record<string, [number, number]> = { p1: [1, 4], p2: [4, 24], p3: [8, 72], p4: [24, 120] };
      const [respond, resolve] = target[String(x.priority)] ?? [24, 120];
      const hours = (Date.parse(now) - Date.parse(String(x.opened_at))) / 3600000;
      if (!x.responded && hours > respond) r.push(`First response breached (${respond}h target, ${Math.floor(hours)}h open)`);
      else if (!x.responded && hours > respond * 0.75) r.push(`First response due within ${Math.ceil(respond - hours)}h`);
      if (!x.resolved && hours > resolve) r.push(`Resolution breached (${resolve}h target)`);
      else if (!x.resolved && hours > resolve * 0.75) r.push(`Resolution due within ${Math.ceil(resolve - hours)}h`);
      return r;
    },
  },
];

export const PACK_BY_ID = new Map(PACKS.map((p) => [p.id, p]));

const VALID: Record<FieldType, (v: unknown, field: Field) => boolean> = {
  id: (v) => typeof v === "string" && /^[A-Za-z0-9_.:\/#-]{1,128}$/.test(v),
  text: (v) => typeof v === "string" && v.trim().length > 0 && v.length <= 500,
  money: (v) => Number.isSafeInteger(v) && (v as number) >= 0,
  currency: (v) => typeof v === "string" && /^[A-Z]{3}$/.test(v),
  bool: (v) => typeof v === "boolean",
  date: (v) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}/.test(v) && Number.isFinite(Date.parse(v)),
  int: (v) => Number.isSafeInteger(v) && (v as number) >= 0,
  enum: (v, field) => typeof v === "string" && (field.options ?? []).includes(v),
};

/** Postel: accept "yes", "TRUE", "1,250.00", "gbp" from forms and imports; store strict values. */
export function coerceFacts(pack: Pack, raw: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const field of pack.fields) {
    let v = raw[field.key];
    if (v === undefined || v === null || v === "") continue;
    if (field.type === "bool" && typeof v === "string") v = /^(true|yes|y|1|done)$/i.test(v.trim()) ? true : /^(false|no|n|0)$/i.test(v.trim()) ? false : v;
    if (field.type === "int" && typeof v === "string" && /^\d+$/.test(v.trim())) v = Number(v.trim());
    if (field.type === "money" && typeof v === "string") {
      const n = Number(v.replace(/[£$€,\s]/g, ""));
      v = Number.isFinite(n) ? Math.round(n * 100) : v;
    }
    if (field.type === "currency" && typeof v === "string") v = v.trim().toUpperCase();
    if (field.type === "enum" && typeof v === "string") v = v.trim().toLowerCase();
    if (typeof v === "string") v = v.trim();
    out[field.key] = v;
  }
  return out;
}

export interface Evidence {
  id: string;
  source: string;
  record_id: string;
  observed_at: string;
  expires_at: string;
  note?: string;
  added_by: string;
}

export type OpsState = "needs-evidence" | "review-required" | "ready-for-approval" | "approved" | "rejected" | "prepared" | "done" | "cancelled";

export interface Evaluation {
  state: "needs-evidence" | "review-required" | "ready-for-approval";
  missing: string[];
  reasons: string[];
  stale_evidence: string[];
  evaluated_at: string;
  evaluated_by: string;
  policy_version: string;
}

export const POLICY_VERSION = "operate-packs/1.0.0";

export function evaluatePack(pack: Pack, facts: Record<string, unknown>, evidence: Evidence[], actor: string, now: string): Evaluation {
  const missing = pack.fields.filter((fd) => !fd.optional && !VALID[fd.type](facts[fd.key], fd)).map((fd) => fd.label);
  const stale = evidence.filter((e) => Date.parse(e.expires_at) <= Date.parse(now) || Date.parse(e.observed_at) > Date.parse(now)).map((e) => e.id);
  const fresh = evidence.length - stale.length;
  if (fresh === 0) missing.push("At least one current piece of evidence (a source record)");
  const reasons = missing.length ? [] : pack.rules(facts, now);
  const state = missing.length ? "needs-evidence" : reasons.length ? "review-required" : "ready-for-approval";
  return { state, missing, reasons, stale_evidence: stale, evaluated_at: now, evaluated_by: actor, policy_version: POLICY_VERSION };
}

export interface OpsCaseData {
  pack: string;
  title: string;
  facts: Record<string, unknown>;
  evidence: Evidence[];
  evaluation: Evaluation | null;
  review?: { by: string; at: string; verdict: "approve" | "reject"; reason: string; exception: boolean };
  task?: PreparedTask;
  outcome?: { by: string; at: string; notes: string };
}

export interface PreparedTask {
  action: string;
  label: string;
  dedupe_key: string;
  mode: "proposal-only";
  prepared_by: string;
  prepared_at: string;
  evidence_ids: string[];
  summary: string;
}

/**
 * Approve or reject an evaluated case. The reviewer must not be the person who evaluated it.
 * A case with review reasons can only be approved as an explicit, reasoned exception.
 */
export function reviewCase(state: OpsState, data: OpsCaseData, actor: { id: string; canApprove: boolean }, verdict: "approve" | "reject", reason: string, exception: boolean, now: string): { state: OpsState; data: OpsCaseData } {
  if (!actor.canApprove) throw new TransitionError("You need approval rights for operations cases.", 403);
  const ev = data.evaluation;
  if (!ev) throw new TransitionError("Evaluate the case first.");
  if (actor.id === ev.evaluated_by) throw new TransitionError("You evaluated this case, so someone else must review it.", 403);
  if (!reason.trim()) throw new TransitionError("Give a reason for the decision.", 422);
  if (state === "needs-evidence") throw new TransitionError(`Still missing: ${ev.missing.join(", ")}.`, 422);
  if (state !== "review-required" && state !== "ready-for-approval") throw new TransitionError(`A ${state} case cannot be reviewed.`);
  if (verdict === "approve" && state === "review-required" && !exception) throw new TransitionError(`This case has open points (${ev.reasons.join("; ")}). Fix them and re-evaluate, or approve as a recorded exception.`, 422);
  const next = structuredClone(data);
  next.review = { by: actor.id, at: now, verdict, reason: reason.trim().slice(0, 2000), exception: verdict === "approve" && state === "review-required" };
  return { state: verdict === "approve" ? "approved" : "rejected", data: next };
}

export function prepareCase(tenant: string, caseId: string, revision: number, state: OpsState, data: OpsCaseData, actor: string, now: string): { state: OpsState; data: OpsCaseData; task: PreparedTask } {
  if (state !== "approved") throw new TransitionError("Approval required before a task is prepared.");
  const pack = PACK_BY_ID.get(data.pack);
  if (!pack) throw new TransitionError("Unknown pack.", 422);
  const task: PreparedTask = {
    action: pack.action,
    label: pack.actionLabel,
    // Same approved revision, same key: a retried request never prepares the task twice.
    dedupe_key: `${tenant}:${caseId}:${revision}:${data.evaluation?.policy_version}`,
    mode: "proposal-only",
    prepared_by: actor,
    prepared_at: now,
    evidence_ids: data.evidence.map((e) => e.id),
    summary: `${pack.actionLabel} for ${data.title}`,
  };
  const next = structuredClone(data);
  next.task = task;
  return { state: "prepared", data: next, task };
}
