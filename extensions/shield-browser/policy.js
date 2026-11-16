/* Local-only classification. No network, logging, HTML interpretation or model calls. */
(function (root) {
  "use strict";
  const APPS = Object.freeze({ "chatgpt.com": "chatgpt", "claude.ai": "claude", "gemini.google.com": "gemini" });
  const MAX_TEXT = 1024 * 1024;
  const DEFAULT = Object.freeze({ mode: "monitor", classifiers: ["credential", "private_key", "email", "payment_card", "custom_keyword"], keywords: [], blocked_apps: [], allowed_apps: [], block_uninspectable_files: false });
  function luhn(value) {
    const digits = value.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) return false;
    let sum = 0, double = false;
    for (let i = digits.length - 1; i >= 0; i--, double = !double) { let n = Number(digits[i]); if (double && (n *= 2) > 9) n -= 9; sum += n; }
    return sum % 10 === 0;
  }
  function classify(text, policy = DEFAULT) {
    const result = [], enabled = new Set(policy.classifiers || []);
    const tests = {
      private_key: /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
      credential: /\bAKIA[A-Z0-9]{16}\b|\b(?:sk-(?:proj-)?|gh[pousr]_)[A-Za-z0-9_-]{20,}|\b(?:password|api[_-]?key|client[_-]?secret)\s*[:=]\s*["']?[^\s"']{8,}|\bBearer\s+[A-Za-z0-9._~-]{20,}/i,
      email: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i
    };
    for (const [kind, regex] of Object.entries(tests)) if (enabled.has(kind) && regex.test(text)) result.push(kind);
    if (enabled.has("payment_card") && (text.match(/\b(?:\d[ -]?){12,18}\d\b/g) || []).some(luhn)) result.push("payment_card");
    if (enabled.has("custom_keyword") && (policy.keywords || []).some(k => typeof k === "string" && k.trim() && text.toLowerCase().includes(k.toLowerCase()))) result.push("custom_keyword");
    return result;
  }
  function evaluate({ app, text = "", policy = DEFAULT, inspectable = true, stale = false }) {
    if (!Object.values(APPS).includes(app)) return { action: "allow", classifiers: [], reason: "unsupported_application" };
    const mode = ["monitor", "warn", "block"].includes(policy.mode) ? policy.mode : "block";
    const oversized = text.length > MAX_TEXT;
    const classifiers = classify(text.slice(0, MAX_TEXT), policy);
    let reason = classifiers.length ? "sensitive_data" : "clear";
    const deniedApp = (policy.blocked_apps || []).includes(app) || (policy.allowed_apps || []).length > 0 && !policy.allowed_apps.includes(app);
    if (deniedApp) reason = "application_policy";
    else if ((!inspectable || oversized) && policy.block_uninspectable_files) reason = "uninspectable_content";
    else if (stale && mode !== "monitor") reason = "policy_unavailable";
    const flagged = reason !== "clear";
    return { action: flagged ? mode : "allow", classifiers, reason };
  }
  function combine(a, b) {
    const ranks = { allow: 0, monitor: 1, warn: 2, block: 3 };
    const strongest = ranks[b.action] > ranks[a.action] ? b : a;
    return { ...strongest, classifiers: [...new Set([...a.classifiers, ...b.classifiers])] };
  }
  const api = Object.freeze({ APPS, DEFAULT, MAX_TEXT, classify, evaluate, luhn, combine });
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.ShieldPolicy = api;
})(globalThis);
