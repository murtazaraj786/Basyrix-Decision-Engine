"use strict";
const API = "https://spyshield-api-rs.basyrix.workers.dev";
let syncing = null;
const ALLOWED = new Set(["https://chatgpt.com", "https://claude.ai", "https://gemini.google.com"]);
const CLASSES = new Set(["credential", "private_key", "email", "payment_card", "custom_keyword"]);
// Content scripts never receive the credential or access the credential store.
async function restrictStorage() { await chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }); }
async function state() { await restrictStorage(); return chrome.storage.local.get(["deviceToken", "protection", "updatedAt", "queue", "error"]); }
async function request(token, path, data) {
  const response = await fetch(API + path, { method: "POST", credentials: "omit", redirect: "error", headers: { "content-type": "application/json", "x-shield-device": token }, body: JSON.stringify(data), signal: AbortSignal.timeout(10000) });
  if (!response.ok) { const error = new Error(response.status === 401 ? "Device credential rejected. Enroll again." : "Shield server unavailable."); error.status = response.status; throw error; }
  return response.json();
}
async function sync() {
  if (syncing) return syncing;
  syncing = (async () => {
    const current = await state();
    if (!current.deviceToken) return;
    try {
      const result = await request(current.deviceToken, "/spyshield/agent/checkin", { version: chrome.runtime.getManifest().version, capabilities: [] });
      if (!result.protection || !Number.isInteger(result.protection.version) || !["monitor", "warn", "block"].includes(result.protection.policy?.mode)) throw new Error("Invalid policy response.");
      await serialized(async () => { if ((await state()).deviceToken === current.deviceToken) await chrome.storage.local.set({ protection: result.protection, updatedAt: Date.now(), error: "" }); });
      // Read after check-in so events queued during the network call are not overwritten.
      const { queue = [] } = await state();
      if (queue.length) {
        await request(current.deviceToken, "/spyshield/agent/events", { events: queue.slice(0, 100) });
        const sent = new Set(queue.slice(0, 100).map(e => e.event_id));
        await serialized(async () => { const latest = await state(); if (latest.deviceToken === current.deviceToken) await chrome.storage.local.set({ queue: (latest.queue || []).filter(e => !sent.has(e.event_id)) }); });
      }
    } catch (error) {
      // Keep the last known policy on network failures. The page fails closed for warn/block
      // when it cannot refresh, rather than silently downgrading protection.
      await chrome.storage.local.set({ error: error.message, ...(error.status === 401 ? { updatedAt: 0 } : {}) });
    }
  })().finally(() => { syncing = null; });
  return syncing;
}
// Serialize writes, including event-queue appends from multiple tabs.
let writes = Promise.resolve();
function serialized(fn) { const next = writes.then(fn, fn); writes = next.catch(() => {}); return next; }
async function dispatch(message, sender) {
  if (sender.id !== chrome.runtime.id) throw new Error("Unknown sender.");
  const extensionPage = sender.url?.startsWith(chrome.runtime.getURL(""));
  const origin = sender.tab && (() => { try { return new URL(sender.url).origin; } catch { return ""; } })();
  if (extensionPage) {
    if (message.type === "configure") {
      if (!/^[a-f0-9]{64}$/i.test(message.token || "")) throw new Error("Enter the 64-character device token.");
      if (syncing) await syncing;
      await serialized(async () => { await restrictStorage(); await chrome.storage.local.clear(); await chrome.storage.local.set({ deviceToken: message.token, queue: [] }); });
      await sync();
    } else if (message.type === "disconnect") {
      if (syncing) await syncing;
      await serialized(async () => { await restrictStorage(); await chrome.storage.local.clear(); });
    } else if (message.type !== "status") throw new Error("Unknown request.");
    const s = await state();
    return { configured: !!s.deviceToken, version: s.protection?.version || 0, mode: s.protection?.policy?.mode || "not connected", updatedAt: s.updatedAt || 0, error: s.error || "", queued: s.queue?.length || 0 };
  }
  if (!ALLOWED.has(origin)) throw new Error("Unsupported application.");
  if (message.type === "policy") {
    const s = await state();
    if (!s.deviceToken) return { configured: false };
    return { configured: true, protection: s.protection || { version: 0, policy: { mode: "block", classifiers: [], keywords: [], blocked_apps: [], allowed_apps: [], block_uninspectable_files: true } }, stale: !s.updatedAt || Date.now() - s.updatedAt > 120000 || (s.queue || []).length >= 100 };
  }
  if (message.type !== "event") throw new Error("Unknown request.");
  const m = message.metadata;
  if (!m || !["allow", "monitor", "warn", "block", "override"].includes(m.action) || !["prompt", "file", "application"].includes(m.surface) || !Array.isArray(m.classifiers) || m.classifiers.length > 5 || m.classifiers.some(c => !CLASSES.has(c)) || !Number.isSafeInteger(m.policy_version) || m.policy_version < 0) throw new Error("Invalid event.");
  const app = { "https://chatgpt.com": "chatgpt", "https://claude.ai": "claude", "https://gemini.google.com": "gemini" }[origin];
  await serialized(async () => {
    const s = await state(); if (!s.deviceToken) return;
    const queue = s.queue || [];
    if (queue.length >= 100) { await chrome.storage.local.set({ error: "Evidence queue full. Open Shield and restore the connection." }); return; }
    queue.push({ event_id: crypto.randomUUID(), kind: "ai_submission", metadata: { app, action: m.action, classifiers: [...new Set(m.classifiers)], policy_version: m.policy_version, surface: m.surface } });
    await chrome.storage.local.set({ queue });
  });
  // The alarm batches evidence; one submission never consumes two extra check-in requests.
  return { accepted: true };
}
chrome.runtime.onMessage.addListener((message, sender, respond) => {
  dispatch(message, sender).then(respond, error => respond({ error: error.message }));
  return true;
});
chrome.runtime.onInstalled.addListener(() => { restrictStorage().then(() => { chrome.alarms.create("shield-sync", { periodInMinutes: 1 }); return sync(); }).catch(() => {}); });
chrome.runtime.onStartup.addListener(() => { chrome.alarms.create("shield-sync", { periodInMinutes: 1 }); sync().catch(() => {}); });
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === "shield-sync") sync().catch(() => {}); });
