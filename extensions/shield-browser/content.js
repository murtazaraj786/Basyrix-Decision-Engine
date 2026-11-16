"use strict";
(() => {
  const P = globalThis.ShieldPolicy, app = P.APPS[location.hostname];
  if (!app) return;
  const adapters = {
    chatgpt: { composer: "#prompt-textarea", send: "[data-testid='send-button'],[aria-label='Send prompt']" },
    claude: { composer: "[contenteditable='true'][data-placeholder],.ProseMirror[contenteditable='true']", send: "button[aria-label='Send message']" },
    gemini: { composer: "rich-textarea [contenteditable='true']", send: "button.send-button,button[aria-label='Send message']" }
  };
  const adapter = adapters[app];
  let current = { configured: false }, ready = false, refreshedAt = 0, warning = null, bypass = null;
  let submitted = null;
  const fileStates = new Map();
  const approvedFileEvents = new WeakSet();
  function fileRevision() { return [...fileStates.keys()].filter(i => i.isConnected).map(i => [...(i.files || [])].map(f => [f.name, f.size, f.lastModified]).join(":")).join("|"); }
  async function refresh() {
    try { const result = await chrome.runtime.sendMessage({ type: "policy" }); if (!result || result.error) throw Error(); current = result; refreshedAt = Date.now(); ready = true; }
    catch { if (current.configured) current.stale = true; }
  }
  refresh(); const timer = setInterval(refresh, 30000);
  addEventListener("focus", refresh);
  addEventListener("pagehide", () => clearInterval(timer), { once: true });
  function report(result, surface) {
    chrome.runtime.sendMessage({ type: "event", metadata: { action: result.action, classifiers: result.classifiers, policy_version: current.protection?.version || 0, surface } }).catch(() => {});
  }
  function show(result, allow) {
    warning?.remove();
    const host = document.createElement("div"); host.setAttribute("role", "presentation");
    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = ":host{all:initial;position:fixed;inset:0;z-index:2147483647;display:grid;place-items:center;background:#0A0C10cc;font-family:system-ui,sans-serif;color:#E2E8F0}section{box-sizing:border-box;background:#0F1117;border:1px solid #1E2D40;border-radius:8px;padding:24px;width:min(440px,calc(100vw - 32px));font:15px/1.5 system-ui,sans-serif}h2{margin:0 0 16px;font-size:22px}p{color:#94A3B8}button{font:inherit;min-height:44px;padding:8px 16px;border-radius:6px;border:1px solid #1E2D40;background:#161B26;color:#E2E8F0;margin:8px 8px 0 0;cursor:pointer}button.primary{background:#37C3EC;color:#0A0C10}button:focus-visible{outline:2px solid #C9F7FF}";
    const section = document.createElement("section"); section.setAttribute("role", "dialog"); section.setAttribute("aria-modal", "true"); section.setAttribute("aria-label", "Basyrix Shield policy");
    const heading = document.createElement("h2"); heading.textContent = result.action === "warn" ? "Check before sharing" : "Submission blocked";
    const text = document.createElement("p");
    text.textContent = result.reason === "policy_unavailable" ? "Shield cannot refresh your policy. Restore the connection and try again." : result.reason === "inspection_pending" ? "Shield is checking the attachment. Try again when the check finishes." : result.reason === "application_policy" ? "Your Shield policy restricts this AI application." : result.reason === "uninspectable_content" ? "Shield cannot inspect this file type or size. Your policy requires inspection." : "Shield found " + result.classifiers.map(s => s.replaceAll("_", " ")).join(", ") + ". Review or remove that information before submitting.";
    const close = document.createElement("button"); close.className = "primary"; close.textContent = "Return to message";
    const previous = document.activeElement;
    close.onclick = () => { host.remove(); warning = null; previous?.focus(); };
    section.append(heading, text, close);
    if (result.action === "warn" && allow) {
      const proceed = document.createElement("button"); proceed.textContent = "Continue once";
      proceed.onclick = () => { host.remove(); warning = null; allow(); };
      section.append(proceed);
    }
    section.addEventListener("keydown", event => {
      if (event.key === "Escape") { event.preventDefault(); close.click(); }
      if (event.key === "Tab") { const buttons = [...section.querySelectorAll("button")]; const index = buttons.indexOf(shadow.activeElement); event.preventDefault(); buttons[(index + (event.shiftKey ? buttons.length - 1 : 1)) % buttons.length].focus(); }
    });
    shadow.append(style, section); (document.body || document.documentElement).append(host); warning = host; close.focus();
  }
  // Attachment checks happen before a submission. Binary, oversized or unreadable attachments
  // are handled by policy. File contents stay in this isolated content script.
  // File inputs often upload immediately on input/change, before the user submits a prompt.
  // Hold BOTH events in capture phase until local inspection and the policy decision finish.
  addEventListener("input", event => {
    if (event.target instanceof HTMLInputElement && event.target.type === "file" && !approvedFileEvents.has(event.target) && (!ready || current.configured)) { event.preventDefault(); event.stopImmediatePropagation(); }
  }, true);
  addEventListener("change", event => {
    if (!(event.target instanceof HTMLInputElement) || event.target.type !== "file") return;
    const input = event.target;
    if (approvedFileEvents.has(input) || ready && !current.configured) return;
    event.preventDefault(); event.stopImmediatePropagation();
    const selectedFiles = [...input.files];
    const revision = selectedFiles.map(f => [f.name, f.size, f.lastModified]).join(":");
    function unchanged() { return revision === [...input.files].map(f => [f.name, f.size, f.lastModified]).join(":"); }
    function release() {
      if (!unchanged()) return;
      approvedFileEvents.add(input);
      try { input.dispatchEvent(new Event("input", { bubbles: true })); input.dispatchEvent(new Event("change", { bubbles: true })); }
      finally { approvedFileEvents.delete(input); }
    }
    fileStates.set(input, { pending: true });
    Promise.all(selectedFiles.map(async file => {
      if (file.size > P.MAX_TEXT || !/^(text\/|application\/(json|xml|javascript))/.test(file.type)) return { inspectable: false, text: "" };
      try { return { inspectable: true, text: await file.text() }; } catch { return { inspectable: false, text: "" }; }
    })).then(files => {
      if (!unchanged()) return;
      fileStates.set(input, { pending: false, files });
      let result = { action: "allow", classifiers: [], reason: "clear" };
      if (!ready || !current.protection) result = { action: "block", classifiers: [], reason: "policy_unavailable" };
      else for (const file of files) result = P.combine(result, P.evaluate({ app, text: file.text, inspectable: file.inspectable, policy: current.protection.policy, stale: current.stale || Date.now() - refreshedAt > 90000 }));
      if (result.action === "allow") { report(result, "file"); return release(); }
      report(result, "file");
      if (result.action === "monitor") return release();
      if (result.action === "warn" && result.reason !== "policy_unavailable") {
        const decisionVersion = current.protection.version;
        show(result, () => {
          if (current.protection?.version !== decisionVersion || current.stale || Date.now() - refreshedAt > 90000) { refresh(); return; }
          report({ ...result, action: "override" }, "file"); release();
        });
      } else {
        input.value = ""; fileStates.delete(input); show(result, null);
      }
    }, () => { input.value = ""; fileStates.delete(input); show({ action: "block", classifiers: [], reason: "uninspectable_content" }, null); });
  }, true);
  function intercept(event) {
    const composer = document.querySelector(adapter.composer);
    if (!composer) return;
    let trigger = null;
    if (event.type === "keydown") {
      if (event.key !== "Enter" || event.shiftKey || event.isComposing || !composer.contains(event.target) && event.target !== composer) return;
      trigger = document.querySelector(adapter.send);
    } else if (event.type === "click") {
      trigger = event.target instanceof Element && event.target.closest(adapter.send); if (!trigger) return;
    } else if (event.type === "submit") {
      if (!(event.target instanceof Element) || !event.target.contains(composer)) return;
      trigger = document.querySelector(adapter.send);
    }
    const text = composer.value ?? composer.innerText ?? composer.textContent ?? "";
    // Continue-once is bound to this exact composer content and policy revision, expires in 1s,
    // and exists only for the synthetic click below. Editing invalidates it.
    if (bypass && bypass.text === text && bypass.files === fileRevision() && bypass.version === current.protection?.version && Date.now() < bypass.until) {
      if (event.type === "click" && !bypass.clicked) { bypass.clicked = true; return; }
      if (event.type === "submit" && bypass.clicked) { bypass = null; return; }
    }
    bypass = null;
    if (event.type === "submit" && submitted && submitted.text === text && submitted.files === fileRevision() && submitted.version === current.protection?.version && Date.now() < submitted.until) { submitted = null; return; }
    let surface = "prompt", result;
    if (!ready) result = { action: "block", classifiers: [], reason: "policy_unavailable" };
    else if (!current.configured) return;
    else {
      const policy = current.protection.policy;
      const stale = current.stale || Date.now() - refreshedAt > 90000;
      result = P.evaluate({ app, text, policy, stale });
      for (const [input, state] of fileStates) {
        if (!input.isConnected || input.files?.length === 0) { fileStates.delete(input); continue; }
        if (state.pending && policy.mode !== "monitor") { result = { action: "block", classifiers: [], reason: "inspection_pending" }; surface = "file"; break; }
        for (const file of state.files || []) {
          const check = P.evaluate({ app, text: file.text, inspectable: file.inspectable, policy, stale });
          if (check.action !== "allow") { result = P.combine(result, check); surface = "file"; }
        }
      }
    }
    if (result.action === "allow") { report(result, surface); submitted = { text, files: fileRevision(), version: current.protection?.version, until: Date.now() + 1000 }; return; }
    report(result, surface);
    if (result.action === "monitor") { submitted = { text, files: fileRevision(), version: current.protection?.version, until: Date.now() + 1000 }; return; }
    event.preventDefault(); event.stopImmediatePropagation();
    // An unavailable policy or incomplete inspection never permits a warning override.
    const canContinue = result.action === "warn" && !["policy_unavailable", "inspection_pending"].includes(result.reason) && trigger;
    const files = fileRevision(), decisionVersion = current.protection?.version;
    show(result, canContinue ? () => {
      if (current.protection?.version !== decisionVersion || current.stale || Date.now() - refreshedAt > 90000 || files !== fileRevision() || text !== (composer.value ?? composer.innerText ?? composer.textContent ?? "")) { refresh(); return; }
      report({ ...result, action: "override" }, surface);
      bypass = { text, files, clicked: false, version: decisionVersion, until: Date.now() + 1000 }; trigger.click();
    } : null);
  }
  addEventListener("submit", intercept, true);
  addEventListener("click", intercept, true);
  addEventListener("keydown", intercept, true);
})();
