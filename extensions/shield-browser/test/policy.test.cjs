const { test } = require("node:test");
const assert = require("node:assert/strict");
const P = require("../policy.js");
const policy = { ...P.DEFAULT, mode: "block" };
test("secrets and private keys are found locally without returning content", () => {
  const text = "api_key=super-secret-value-123456";
  const r = P.evaluate({ app: "chatgpt", text, policy });
  assert.equal(r.action, "block"); assert.deepEqual(r.classifiers, ["credential"]); assert.ok(!JSON.stringify(r).includes("super-secret"));
  assert.ok(P.classify("-----BEGIN OPENSSH PRIVATE KEY-----", policy).includes("private_key"));
});
test("payment cards require a Luhn check", () => { assert.ok(P.classify("4111 1111 1111 1111", policy).includes("payment_card")); assert.ok(!P.classify("4111 1111 1111 1112", policy).includes("payment_card")); });
test("monitor, warn and block remain distinct", () => { for (const mode of ["monitor", "warn", "block"]) assert.equal(P.evaluate({ app: "claude", text: "person@example.test", policy: { ...policy, mode } }).action, mode); });
test("application policy cannot be bypassed by an empty prompt", () => { assert.equal(P.evaluate({ app: "gemini", policy: { ...policy, allowed_apps: ["chatgpt"] } }).action, "block"); });
test("unsupported apps are not claimed as protected", () => { assert.equal(P.evaluate({ app: "unknown", policy }).reason, "unsupported_application"); });
test("oversized and unreadable files use the configured policy", () => { for (const input of [{ inspectable: false }, { text: "x".repeat(P.MAX_TEXT + 1) }]) assert.equal(P.evaluate({ app: "chatgpt", ...input, policy: { ...policy, block_uninspectable_files: true } }).action, "block"); });
test("offline warn/block policies fail closed and monitor remains monitor", () => { assert.equal(P.evaluate({ app: "chatgpt", policy, stale: true }).action, "block"); assert.equal(P.evaluate({ app: "chatgpt", policy: { ...policy, mode: "warn" }, stale: true }).reason, "policy_unavailable"); });
test("custom keywords are literals, not executable regex", () => { const p = { ...policy, keywords: ["confidential[.*]"] }; assert.equal(P.evaluate({ app: "chatgpt", policy: p, text: "confidential[.*]" }).action, "block"); assert.equal(P.evaluate({ app: "chatgpt", policy: p, text: "confidentialstuff" }).action, "allow"); });
test("a clean or lower-risk attachment never weakens a blocked prompt", () => { assert.equal(P.combine({ action: "block", classifiers: ["credential"], reason: "sensitive_data" }, { action: "monitor", classifiers: ["email"], reason: "sensitive_data" }).action, "block"); });
