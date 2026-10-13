import { evaluate, review, prepareTask } from './engine.mjs';
const now = new Date().toISOString();
const input = {
  id: 'invoice-001', tenantId: 'demo-company', pack: 'invoice-review',
  evidence: [{ id: 'erp-001', source: 'demo-erp', recordId: 'bundle-001', tenantId: 'demo-company', observedAt: now, expiresAt: new Date(Date.now() + 3600000).toISOString() }],
  facts: { supplierId: 'supplier-001', invoiceId: 'inv-001', purchaseOrderId: 'po-001', invoiceMinor: 125000, orderMinor: 125000, receivedMinor: 125000, invoiceCurrency: 'GBP', orderCurrency: 'GBP', receiptCurrency: 'GBP', duplicate: false, bankVerified: true },
};
const creator = { id: 'connector-worker', tenantId: input.tenantId, permissions: ['ops:evaluate'] };
const reviewer = { id: 'finance-owner', tenantId: input.tenantId, permissions: ['finance-reviewer'] };
const preparer = { id: 'task-worker', tenantId: input.tenantId, permissions: ['ops:prepare'] };
console.log(JSON.stringify(prepareTask(review(evaluate(input, creator, now), reviewer, 'approve', 'Matched evidence reviewed', now), preparer, now), null, 2));
