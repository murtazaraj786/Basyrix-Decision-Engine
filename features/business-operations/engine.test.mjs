import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, review, prepareTask } from './engine.mjs';
const now = '2026-10-13T17:00:00.000Z';
const creator = { id: 'creator', tenantId: 'tenant-a', permissions: ['ops:evaluate', 'finance-reviewer'] };
const reviewer = { id: 'reviewer', tenantId: 'tenant-a', permissions: ['finance-reviewer', 'procurement-reviewer'] };
const preparer = { id: 'preparer', tenantId: 'tenant-a', permissions: ['ops:prepare'] };
function fixture(pack = 'invoice-review') {
  return { id: 'case-001', tenantId: 'tenant-a', pack,
    evidence: [{ id: 'e1', source: 'erp', recordId: 'record-1', tenantId: 'tenant-a', observedAt: now, expiresAt: '2026-10-13T18:00:00.000Z' }],
    facts: { supplierId: 's1', invoiceId: 'i1', purchaseOrderId: 'p1', invoiceMinor: 10000, orderMinor: 10000, receivedMinor: 10000, invoiceCurrency: 'GBP', orderCurrency: 'GBP', receiptCurrency: 'GBP', duplicate: false, bankVerified: true } };
}
test('matched invoice creates a proposal after separate approval', () => {
  const d = evaluate(fixture(), creator, now);
  assert.equal(d.state, 'ready-for-approval');
  const task = prepareTask(review(d, reviewer, 'approve', 'Reviewed', now), preparer, now);
  assert.equal(task.mode, 'proposal-only'); assert.equal(task.action, 'prepare-payment-review');
});
test('foreign actors and foreign evidence are rejected', () => {
  assert.throws(() => evaluate(fixture(), { ...creator, tenantId: 'tenant-b' }, now));
  const f = fixture(); f.evidence[0].tenantId = 'tenant-b'; assert.throws(() => evaluate(f, creator, now));
  assert.throws(() => review(evaluate(fixture(), creator, now), { ...reviewer, tenantId: 'tenant-b' }, 'approve', 'Reviewed', now));
});
test('missing and malformed financial facts never become ready', () => {
  for (const v of [undefined, '10000', -1, NaN, 1.5, Infinity]) {
    const f = fixture(); f.facts.invoiceMinor = v;
    assert.equal(evaluate(f, creator, now).state, 'needs-evidence');
  }
});
test('duplicate, changed bank, mismatch, currencies and zero values require review', () => {
  for (const changes of [{ duplicate: true }, { bankVerified: false }, { receivedMinor: 9999 }, { receiptCurrency: 'USD' }, { invoiceMinor: 0, orderMinor: 0, receivedMinor: 0 }]) {
    const f = fixture(); Object.assign(f.facts, changes); const d = evaluate(f, creator, now);
    assert.equal(d.state, 'review-required'); assert.equal(d.proposedAction, null);
    assert.throws(() => review(d, reviewer, 'approve', 'Override', now));
  }
});
test('stale, future and malformed evidence fails closed', () => {
  for (const changes of [{ expiresAt: now }, { observedAt: '2026-10-13T17:01:00.000Z' }, { expiresAt: 'bad' }]) {
    const f = fixture(); Object.assign(f.evidence[0], changes); assert.throws(() => evaluate(f, creator, now));
  }
});
test('separation of duties, role and approval are required', () => {
  const d = evaluate(fixture(), creator, now);
  assert.throws(() => review(d, creator, 'approve', 'Self review', now));
  assert.throws(() => review(d, { ...reviewer, permissions: [] }, 'approve', 'Reviewed', now));
  assert.throws(() => prepareTask(d, preparer, now));
  assert.throws(() => review(d, reviewer, 'approve', '', now));
});
test('expired approvals cannot prepare tasks and repeated review is rejected', () => {
  const d = evaluate(fixture(), creator, now); const approved = review(d, reviewer, 'approve', 'Reviewed', now);
  assert.throws(() => prepareTask(approved, preparer, '2026-10-13T18:00:00.000Z'));
  assert.throws(() => review(approved, reviewer, 'approve', 'Again', now));
  assert.throws(() => prepareTask(review(d, reviewer, 'reject', 'Rejected', now), preparer, now));
});
test('decision retains immutable snapshot when original evidence changes', () => {
  const f = fixture(); const d = evaluate(f, creator, now); f.facts.invoiceMinor = 50000;
  assert.equal(d.facts.invoiceMinor, 10000); assert.throws(() => { d.facts.invoiceMinor = 50000; });
});
test('supplier pack requires verified facts and clear due diligence', () => {
  const f = fixture('supplier-onboarding'); f.facts = { supplierId: 's1', identityVerified: true, bankVerified: true, contractReviewed: true, dueDiligence: 'clear' };
  assert.equal(evaluate(f, creator, now).state, 'ready-for-approval');
  f.facts.dueDiligence = 'unknown'; assert.equal(evaluate(f, creator, now).state, 'review-required');
});
test('renewal pack surfaces utilisation, deadline and inconsistent seats', () => {
  const f = fixture('contract-renewal'); f.facts = { contractId: 'c1', ownerId: 'o1', noticeDeadline: '2026-11-01T00:00:00.000Z', annualMinor: 100000, currency: 'GBP', usedSeats: 90, purchasedSeats: 100 };
  assert.equal(evaluate(f, creator, now).state, 'ready-for-approval');
  f.facts.usedSeats = 40; assert.match(evaluate(f, creator, now).reasons.join(' '), /Low utilisation/);
  f.facts.usedSeats = 101; assert.match(evaluate(f, creator, now).reasons.join(' '), /inconsistent/);
  f.facts.noticeDeadline = now; assert.match(evaluate(f, creator, now).reasons.join(' '), /deadline/);
});
