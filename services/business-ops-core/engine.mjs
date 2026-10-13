// Portable deterministic decision core. No network calls or external writes.
// Callers MUST derive actor and tenant from verified authentication and supply
// connector-verified facts. Never use browser-supplied facts as trusted evidence.
export const PACKS = Object.freeze({
  'invoice-review': { domain: 'finance', reviewer: 'finance-reviewer', action: 'prepare-payment-review' },
  'supplier-onboarding': { domain: 'procurement', reviewer: 'procurement-reviewer', action: 'prepare-supplier-record' },
  'contract-renewal': { domain: 'procurement', reviewer: 'procurement-reviewer', action: 'prepare-renewal-task' },
});
const id = value => typeof value === 'string' && /^[a-zA-Z0-9_.:-]{1,128}$/.test(value);
const date = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(value) && Number.isFinite(Date.parse(value));
const validMoney = value => Number.isSafeInteger(value) && value >= 0;
const currency = value => typeof value === 'string' && /^[A-Z]{3}$/.test(value);
function requireActor(actor, tenant, permission) {
  if (!actor || !id(actor.id) || actor.tenantId !== tenant || !Array.isArray(actor.permissions) || !actor.permissions.includes(permission)) {
    throw new Error('Actor lacks tenant-scoped permission');
  }
}
function immutable(value) {
  const copy = structuredClone(value);
  function freeze(v) { if (v && typeof v === 'object') { Object.values(v).forEach(freeze); Object.freeze(v); } }
  freeze(copy); return copy;
}
function envelope(input, actor, now) {
  if (!input || !id(input.id) || !id(input.tenantId) || !Object.hasOwn(PACKS, input.pack)) throw new Error('Invalid situation envelope');
  requireActor(actor, input.tenantId, 'ops:evaluate');
  if (!date(now)) throw new Error('Invalid evaluation time');
  if (!Array.isArray(input.evidence) || !input.evidence.length) throw new Error('Evidence required');
  for (const e of input.evidence) {
    if (!e || !id(e.id) || !id(e.source) || !id(e.recordId) || e.tenantId !== input.tenantId || !date(e.observedAt) || !date(e.expiresAt)) throw new Error('Invalid evidence');
    if (Date.parse(e.observedAt) > Date.parse(now) || Date.parse(e.expiresAt) <= Date.parse(now) || Date.parse(e.expiresAt) <= Date.parse(e.observedAt)) throw new Error('Evidence is stale or future dated');
  }
}
export function evaluate(input, actor, now = new Date().toISOString()) {
  envelope(input, actor, now);
  const f = input.facts;
  if (!f || typeof f !== 'object' || Array.isArray(f)) throw new Error('Facts required');
  const reasons = [];
  const missing = [];
  const need = (key, validator) => { if (!validator(f[key])) missing.push(key); };
  if (input.pack === 'invoice-review') {
    ['supplierId', 'invoiceId', 'purchaseOrderId'].forEach(k => need(k, id));
    ['invoiceMinor', 'orderMinor', 'receivedMinor'].forEach(k => need(k, validMoney));
    ['invoiceCurrency', 'orderCurrency', 'receiptCurrency'].forEach(k => need(k, currency));
    ['duplicate', 'bankVerified'].forEach(k => need(k, v => typeof v === 'boolean'));
    if (!missing.length) {
      if (f.duplicate) reasons.push('Possible duplicate invoice');
      if (!f.bankVerified) reasons.push('Supplier bank verification required');
      if (f.invoiceMinor === 0) reasons.push('Zero-value invoice requires review');
      if (f.invoiceCurrency !== f.orderCurrency || f.invoiceCurrency !== f.receiptCurrency) reasons.push('Currency mismatch');
      if (f.invoiceMinor !== f.orderMinor || f.invoiceMinor !== f.receivedMinor) reasons.push('Invoice, order and receipt amounts differ');
    }
  } else if (input.pack === 'supplier-onboarding') {
    need('supplierId', id);
    ['identityVerified', 'bankVerified', 'contractReviewed'].forEach(k => need(k, v => typeof v === 'boolean'));
    need('dueDiligence', v => ['clear', 'review', 'unknown'].includes(v));
    if (!missing.length) {
      for (const k of ['identityVerified', 'bankVerified', 'contractReviewed']) if (!f[k]) reasons.push(k + ' requires review');
      if (f.dueDiligence !== 'clear') reasons.push('Due diligence requires specialist review');
    }
  } else {
    need('contractId', id); need('ownerId', id);
    need('noticeDeadline', date); need('annualMinor', validMoney); need('currency', currency);
    need('usedSeats', v => Number.isSafeInteger(v) && v >= 0);
    need('purchasedSeats', v => Number.isSafeInteger(v) && v > 0);
    if (!missing.length) {
      if (f.usedSeats > f.purchasedSeats) reasons.push('Seat counts inconsistent');
      if (Date.parse(f.noticeDeadline) <= Date.parse(now)) reasons.push('Notice deadline passed or due');
      if (f.usedSeats / f.purchasedSeats < 0.6) reasons.push('Low utilisation: review before renewal');
    }
  }
  const outcome = missing.length ? 'needs-evidence' : reasons.length ? 'review-required' : 'ready-for-approval';
  return immutable({
    id: input.id, tenantId: input.tenantId, pack: input.pack,
    policyVersion: 'business-ops/0.1.0', evaluatedAt: now,
    expiresAt: new Date(Math.min(...input.evidence.map(e => Date.parse(e.expiresAt)), Date.parse(now) + 3600000)).toISOString(),
    evaluatedBy: actor.id, state: outcome, reasons, missing,
    evidence: input.evidence, facts: f,
    proposedAction: outcome === 'ready-for-approval' ? PACKS[input.pack].action : null,
    audit: [{ event: 'evaluated', actorId: actor.id, at: now, state: outcome }],
  });
}
// Persist decisions server-side. The reviewer must load the stored immutable
// decision; accepting a client-supplied decision would bypass the policy gate.
export function review(decision, actor, verdict, reason, now = new Date().toISOString()) {
  if (!decision || !Object.hasOwn(PACKS, decision.pack)) throw new Error('Invalid decision');
  requireActor(actor, decision.tenantId, PACKS[decision.pack].reviewer);
  if (!date(now) || Date.parse(now) < Date.parse(decision.evaluatedAt) || Date.parse(now) >= Date.parse(decision.expiresAt)) throw new Error('Decision expired or invalid review time');
  if (actor.id === decision.evaluatedBy) throw new Error('Separate reviewer required');
  if (!['approve', 'reject'].includes(verdict) || typeof reason !== 'string' || !reason.trim() || reason.length > 2000) throw new Error('Verdict and bounded reason required');
  if (decision.state !== 'ready-for-approval') throw new Error('Only a ready decision can be reviewed; correct evidence and re-evaluate');
  const state = verdict === 'approve' ? 'approved-for-preparation' : 'rejected';
  return immutable({ ...decision, state, audit: [...decision.audit, { event: verdict, actorId: actor.id, at: now, reason: reason.trim() }] });
}
// A task packet is a proposal only. No payments, signatures, employment
// decisions or source-system updates are executed by this starter.
export function prepareTask(decision, actor, now = new Date().toISOString()) {
  requireActor(actor, decision.tenantId, 'ops:prepare');
  if (!date(now) || Date.parse(now) < Date.parse(decision.evaluatedAt) || Date.parse(now) >= Date.parse(decision.expiresAt)) throw new Error('Decision expired or invalid preparation time');
  if (decision.state !== 'approved-for-preparation') throw new Error('Approval required');
  return immutable({
    tenantId: decision.tenantId, situationId: decision.id, action: decision.proposedAction,
    dedupeKey: `${decision.tenantId}:${decision.id}:${decision.policyVersion}:${decision.evaluatedAt}`,
    evidenceIds: decision.evidence.map(e => e.id), mode: 'proposal-only',
    preparedBy: actor.id, preparedAt: now, decision,
  });
}
