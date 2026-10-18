/**
 * Change control: requests, risk, approvals, freeze windows, implementation and review.
 *
 * The rules are the ones change boards apply by hand (ITIL-style standard / normal / emergency),
 * written down so the system enforces them: nobody approves their own change, a high-risk change
 * needs two approvers, nothing starts outside its window or inside a freeze, a failed change must
 * say whether it was rolled back, and an emergency change still gets a post-implementation review.
 */

export type ChangeType = "standard" | "normal" | "emergency";
export type ChangeState =
  | "draft"
  | "awaiting-approval"
  | "approved"
  | "rejected"
  | "in-progress"
  | "implemented"
  | "failed"
  | "rolled-back"
  | "review"
  | "closed"
  | "cancelled";

export interface ChangeData {
  title: string;
  description: string;
  type: ChangeType;
  system: string;
  /** What the change touches. Each "true" adds risk. */
  production: boolean;
  data_change: boolean;
  security_impact: boolean;
  customer_facing: boolean;
  affected_users: number;
  has_rollback_plan: boolean;
  tested: boolean;
  rollback_plan?: string;
  test_evidence?: string;
  window_start?: string;
  window_end?: string;
  approvals: Array<{ by: string; at: string; verdict: "approve" | "reject"; reason: string }>;
  implemented_at?: string;
  outcome_notes?: string;
  review_notes?: string;
  linked?: string[];
}

export interface FreezeWindow {
  name: string;
  start: string;
  end: string;
}

export interface RiskAssessment {
  score: number;
  level: "low" | "medium" | "high";
  factors: string[];
  approvals_required: number;
  needs_review: boolean;
}

export function assessChange(c: ChangeData): RiskAssessment {
  const factors: string[] = [];
  let score = 0;
  const add = (points: number, why: string) => {
    score += points;
    factors.push(why);
  };
  if (c.production) add(3, "Changes production");
  if (c.data_change) add(2, "Changes or migrates data");
  if (c.security_impact) add(3, "Affects access, secrets or security controls");
  if (c.customer_facing) add(2, "Customers will notice");
  if (c.affected_users >= 1000) add(3, `${c.affected_users.toLocaleString("en-GB")} users affected`);
  else if (c.affected_users >= 100) add(2, `${c.affected_users} users affected`);
  else if (c.affected_users > 0) add(1, `${c.affected_users} users affected`);
  if (!c.has_rollback_plan) add(3, "No rollback plan");
  if (!c.tested) add(2, "Not tested outside production");
  if (c.type === "emergency") add(2, "Emergency change, less time to review");
  const level = score >= 9 ? "high" : score >= 4 ? "medium" : "low";
  const approvals_required = c.type === "standard" && level === "low" ? 0 : level === "high" ? 2 : 1;
  return { score, level, factors, approvals_required, needs_review: c.type === "emergency" || level === "high" };
}

/** What still blocks a change from being submitted, in words. */
export function readiness(c: ChangeData): string[] {
  const missing: string[] = [];
  if (!c.title?.trim()) missing.push("A title");
  if (!c.description?.trim()) missing.push("What is changing and why");
  if (!c.system?.trim()) missing.push("The system being changed");
  if (c.type !== "emergency") {
    if (!c.window_start || !c.window_end) missing.push("A change window");
    else if (Date.parse(c.window_end) <= Date.parse(c.window_start)) missing.push("A window that ends after it starts");
  }
  if (c.has_rollback_plan && !c.rollback_plan?.trim()) missing.push("The rollback steps");
  if (c.tested && !c.test_evidence?.trim()) missing.push("Where it was tested");
  return missing;
}

export function freezeConflict(c: ChangeData, freezes: FreezeWindow[]): FreezeWindow | null {
  if (c.type === "emergency" || !c.window_start || !c.window_end) return null;
  const s = Date.parse(c.window_start);
  const e = Date.parse(c.window_end);
  return freezes.find((f) => Date.parse(f.start) < e && Date.parse(f.end) > s) ?? null;
}

export interface Actor {
  id: string;
  canApprove: boolean;
}

export class TransitionError extends Error {
  constructor(message: string, readonly status = 409) {
    super(message);
  }
}

export interface Transition {
  state: ChangeState;
  data: ChangeData;
  event: string;
}

const ALLOWED: Record<ChangeState, ChangeState[]> = {
  draft: ["awaiting-approval", "approved", "in-progress", "cancelled"],
  "awaiting-approval": ["approved", "rejected", "draft", "cancelled"],
  approved: ["in-progress", "cancelled", "draft"],
  rejected: ["draft"],
  "in-progress": ["implemented", "failed"],
  implemented: ["review", "closed"],
  failed: ["rolled-back", "review"],
  "rolled-back": ["review"],
  review: ["closed"],
  closed: [],
  cancelled: [],
};

/**
 * Moves a change one step. `owner` is whoever raised it. Returns the new state and data, or throws
 * a TransitionError that explains, in plain words, what is missing.
 */
export function transitionChange(
  current: { state: ChangeState; data: ChangeData; owner: string },
  action: "submit" | "approve" | "reject" | "start" | "complete" | "fail" | "rollback" | "review" | "close" | "cancel" | "reopen",
  actor: Actor,
  input: { reason?: string; notes?: string },
  ctx: { now: string; freezes: FreezeWindow[] }
): Transition {
  const { state, owner } = current;
  const data: ChangeData = structuredClone(current.data);
  const risk = assessChange(data);
  const go = (next: ChangeState, event: string): Transition => {
    if (!ALLOWED[state].includes(next)) throw new TransitionError(`A change that is ${state} cannot move to ${next}.`);
    return { state: next, data, event };
  };
  switch (action) {
    case "submit": {
      const missing = readiness(data);
      if (missing.length) throw new TransitionError(`Before submitting, add: ${missing.join(", ")}.`, 422);
      const freeze = freezeConflict(data, ctx.freezes);
      if (freeze) throw new TransitionError(`The window overlaps the "${freeze.name}" change freeze. Move it or raise it as an emergency change.`, 422);
      if (risk.approvals_required === 0) return go("approved", "pre-approved standard change");
      if (data.type === "emergency") return go("in-progress", "emergency change started, approval and review follow");
      return go("awaiting-approval", "submitted for approval");
    }
    case "approve":
    case "reject": {
      if (!actor.canApprove) throw new TransitionError("You need change approval rights.", 403);
      if (actor.id === owner) throw new TransitionError("You raised this change, so someone else must approve it.", 403);
      if (data.approvals.some((a) => a.by === actor.id)) throw new TransitionError("You have already recorded a decision on this change.");
      const reason = input.reason?.trim();
      if (!reason) throw new TransitionError("Give a reason for the decision.", 422);
      const emergencyRetro = data.type === "emergency" && ["in-progress", "implemented", "failed", "rolled-back", "review"].includes(state);
      if (!emergencyRetro && state !== "awaiting-approval") throw new TransitionError("This change is not waiting for approval.");
      data.approvals.push({ by: actor.id, at: ctx.now, verdict: action, reason: reason.slice(0, 2000) });
      if (emergencyRetro) return { state, data, event: `retrospective ${action}` };
      if (action === "reject") return go("rejected", "rejected");
      const yes = data.approvals.filter((a) => a.verdict === "approve").length;
      if (yes >= risk.approvals_required) return go("approved", `approved (${yes} of ${risk.approvals_required})`);
      return { state, data, event: `approval ${yes} of ${risk.approvals_required}` };
    }
    case "start": {
      if (data.window_start && Date.parse(ctx.now) < Date.parse(data.window_start)) throw new TransitionError(`The change window opens at ${data.window_start}.`, 422);
      if (data.window_end && Date.parse(ctx.now) > Date.parse(data.window_end)) throw new TransitionError("The change window has closed. Reschedule and resubmit.", 422);
      const freeze = freezeConflict({ ...data, window_start: ctx.now, window_end: ctx.now }, ctx.freezes);
      if (freeze && data.type !== "emergency") throw new TransitionError(`"${freeze.name}" change freeze is in force.`, 422);
      return go("in-progress", "implementation started");
    }
    case "complete":
      data.implemented_at = ctx.now;
      data.outcome_notes = input.notes?.trim() || data.outcome_notes;
      return go("implemented", "implemented");
    case "fail":
      if (!input.notes?.trim()) throw new TransitionError("Say what went wrong.", 422);
      data.outcome_notes = input.notes.trim();
      return go("failed", "implementation failed");
    case "rollback":
      data.outcome_notes = [data.outcome_notes, input.notes?.trim()].filter(Boolean).join("\n");
      return go("rolled-back", "rolled back");
    case "review":
      return go("review", "post-implementation review opened");
    case "close": {
      if (state === "implemented" && risk.needs_review) throw new TransitionError("This change needs a post-implementation review before it closes.", 422);
      if (state === "review") {
        if (!input.notes?.trim()) throw new TransitionError("Record what the review found.", 422);
        data.review_notes = input.notes.trim();
        if (data.type === "emergency" && !data.approvals.some((a) => a.verdict === "approve")) throw new TransitionError("An emergency change needs a retrospective approval from someone else before it closes.", 422);
      }
      return go("closed", "closed");
    }
    case "cancel":
      return go("cancelled", "cancelled");
    case "reopen":
      data.approvals = [];
      return go("draft", "reopened for editing, earlier approvals cleared");
  }
}

/** Collisions: other active changes on the same system with overlapping windows. */
export function collisions(c: { id: string; data: ChangeData }, others: Array<{ id: string; state: string; data: ChangeData }>): string[] {
  if (!c.data.window_start || !c.data.window_end) return [];
  const s = Date.parse(c.data.window_start);
  const e = Date.parse(c.data.window_end);
  return others
    .filter((o) => o.id !== c.id && ["awaiting-approval", "approved", "in-progress"].includes(o.state))
    .filter((o) => o.data.system.trim().toLowerCase() === c.data.system.trim().toLowerCase())
    .filter((o) => o.data.window_start && o.data.window_end && Date.parse(o.data.window_start) < e && Date.parse(o.data.window_end) > s)
    .map((o) => o.id);
}
