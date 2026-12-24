// SPDX-License-Identifier: MIT
// Synthetic policy exercise only; not an authorization API or tracking integration.
// Claims here are fixtures, never credentials or proof.
const ACTIONS = new Set(["review-enrollment", "review-renewal", "read-status", "hold"]);
const scopes = Object.freeze(["review-enrollment", "review-renewal", "read-status", "hold"]);
export const MAX_REVIEW_AGE_MS = 30 * 24 * 60 * 60 * 1000;

export function guardianReview({ actor, record, action, now }) {
  const deny = reason => ({ allowed: false, reason });
  if (!ACTIONS.has(action)) return deny("unknown-or-forbidden-action");
  if (!actor || !record || !Number.isSafeInteger(now) || now <= 0) return deny("missing-context");
  if (actor.synthetic !== true || record.synthetic !== true) return deny("synthetic-only");
  if (actor.role !== "guardian-admin" || actor.tenant !== record.tenant || !actor.tenant)
    return deny("wrong-role-or-tenant");
  if (record.subjectKind !== "child" || !record.child || !record.device || !actor.id)
    return deny("child-device-scope-required");
  if (!Array.isArray(actor.assignments) || !actor.assignments.some(a =>
    a && a.child === record.child && a.device === record.device))
    return deny("unassigned-child-device");

  // A request to put an assigned record on hold is always permitted;
  // it cannot disclose a location or activate any functionality.
  if (action === "hold") return { allowed: true, effect: "review-hold-only" };
  if (record.hold !== false || record.disputed !== false || record.withdrawn !== false)
    return deny("welfare-hold-or-dispute");
  if (record.authority !== "independently-reviewed" || record.reviewedGuardian !== actor.id ||
      !Number.isSafeInteger(record.reviewedAt) || !Number.isSafeInteger(record.reviewUntil) ||
      record.reviewedAt > now || record.reviewUntil <= now ||
      record.reviewUntil <= record.reviewedAt ||
      record.reviewUntil - record.reviewedAt > MAX_REVIEW_AGE_MS)
    return deny("authority-unverified-or-expired");
  if (record.reviewerRole !== "independent-safeguarding-reviewer" ||
      !record.reviewerId || record.reviewerId === actor.id)
    return deny("independent-review-required");
  if (record.notice !== "accessible-delivered" || record.visibleStatus !== true)
    return deny("notice-or-visible-status-missing");
  if (record.assent !== "affirmative" && record.assent !== "individual-safeguarding-review")
    return deny("assent-or-support-review-required");
  if (record.assent === "individual-safeguarding-review" && record.supportReview !== true)
    return deny("support-review-required");
  if (record.secondaryReview !== "resolved" && record.secondaryReview !== "not-required-reviewed")
    return deny("secondary-guardian-review-required");
  return { allowed: true, effect: action === "read-status" ? "synthetic-review-status" : "prepare-review-only" };
}
export {scopes};
