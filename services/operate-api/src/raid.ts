/**
 * RAID log for programmes and management: risks, assumptions, issues, decisions, dependencies.
 *
 * What a PMO consultant maintains in a spreadsheet, with the discipline enforced: every item has
 * an owner and a review date, risks are scored the same way every time, a red risk without a
 * mitigation escalates itself, and decisions are append-only once recorded.
 */
import { TransitionError } from "./change";

export type RaidKind = "risk" | "assumption" | "issue" | "decision" | "dependency";
export type RaidState = "open" | "mitigating" | "accepted" | "closed" | "recorded" | "superseded";

export interface RaidData {
  title: string;
  description: string;
  owner?: string;
  /** 1-5 each, risks and issues. */
  likelihood?: number;
  impact?: number;
  mitigation?: string;
  due?: string;
  /** Decisions: what was decided, who decided, the options weighed. */
  decision?: string;
  decided_by?: string;
  options?: string[];
  /** Dependencies: on whom or what. */
  depends_on?: string;
  /** Assumptions: how it will be validated. */
  validation?: string;
  programme?: string;
  history: Array<{ at: string; by: string; event: string }>;
}

export interface RaidAssessment {
  score: number | null;
  rag: "red" | "amber" | "green" | null;
  escalate: string[];
}

export function assessRaid(kind: RaidKind, state: RaidState, d: RaidData, now: string): RaidAssessment {
  const escalate: string[] = [];
  let score: number | null = null;
  let rag: RaidAssessment["rag"] = null;
  if (kind === "risk" || kind === "issue") {
    const l = kind === "issue" ? 5 : clamp(d.likelihood);
    const i = clamp(d.impact);
    score = l * i;
    rag = score >= 15 ? "red" : score >= 8 ? "amber" : "green";
  }
  const open = state === "open" || state === "mitigating";
  if (open) {
    if (!d.owner) escalate.push("No owner");
    if (rag === "red" && !d.mitigation?.trim()) escalate.push("Red with no mitigation");
    if (d.due && Date.parse(d.due) < Date.parse(now)) escalate.push(`Overdue since ${d.due.slice(0, 10)}`);
    if (kind === "dependency" && !d.depends_on?.trim()) escalate.push("Dependency not named");
    if (kind === "assumption" && !d.validation?.trim()) escalate.push("No way to validate it");
  }
  return { score, rag, escalate };
}

function clamp(v: number | undefined): number {
  return Math.max(1, Math.min(5, Math.round(Number(v) || 1)));
}

export function initialState(kind: RaidKind): RaidState {
  return kind === "decision" ? "recorded" : "open";
}

/** Decisions are a record: once recorded only `supersede` can follow, and the text is frozen. */
export function transitionRaid(
  current: { kind: RaidKind; state: RaidState; data: RaidData },
  action: "mitigate" | "accept" | "close" | "reopen" | "supersede",
  actor: { id: string; canApprove: boolean },
  input: { reason?: string; superseded_by?: string },
  now: string
): { state: RaidState; data: RaidData; event: string } {
  const data = structuredClone(current.data);
  const a = assessRaid(current.kind, current.state, data, now);
  const log = (event: string) => data.history.push({ at: now, by: actor.id, event });
  if (current.kind === "decision") {
    if (action !== "supersede") throw new TransitionError("A recorded decision cannot change. Record a new decision that supersedes it.");
    if (current.state !== "recorded") throw new TransitionError("Already superseded.");
    if (!input.superseded_by) throw new TransitionError("Name the decision that supersedes this one.", 422);
    log(`superseded by ${input.superseded_by}`);
    return { state: "superseded", data, event: "superseded" };
  }
  switch (action) {
    case "mitigate":
      if (!data.mitigation?.trim()) throw new TransitionError("Write the mitigation first.", 422);
      if (current.state !== "open") throw new TransitionError("Only an open item can move to mitigating.");
      log("mitigation in progress");
      return { state: "mitigating", data, event: "mitigating" };
    case "accept": {
      if (current.kind !== "risk") throw new TransitionError("Only a risk can be accepted.");
      if (!input.reason?.trim()) throw new TransitionError("Say why the risk is acceptable.", 422);
      if (a.rag === "red") {
        if (!actor.canApprove) throw new TransitionError("Accepting a red risk needs approval rights.", 403);
        if (actor.id === data.owner) throw new TransitionError("The risk owner cannot accept their own red risk. Ask an approver.", 403);
      }
      log(`accepted: ${input.reason.trim().slice(0, 500)}`);
      return { state: "accepted", data, event: "accepted" };
    }
    case "close":
      if (current.state === "closed") throw new TransitionError("Already closed.");
      if (!input.reason?.trim()) throw new TransitionError("Say how it was resolved.", 422);
      log(`closed: ${input.reason.trim().slice(0, 500)}`);
      return { state: "closed", data, event: "closed" };
    case "reopen":
      if (current.state !== "closed" && current.state !== "accepted") throw new TransitionError("Only a closed or accepted item can reopen.");
      log("reopened");
      return { state: "open", data, event: "reopened" };
    case "supersede":
      throw new TransitionError("Only decisions are superseded.");
  }
}
