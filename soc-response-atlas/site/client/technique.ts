export {};
const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
const panels = Array.from(document.querySelectorAll<HTMLElement>('[role="tabpanel"]'));

function select(tab: HTMLButtonElement, focus = false) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
  }
  for (const p of panels) p.hidden = p.id !== `tab-${tab.dataset.tab}`;
  if (focus) tab.focus();
}
tabs.forEach((t, i) => {
  t.addEventListener("click", () => select(t));
  t.addEventListener("keydown", (e) => {
    const k = e.key;
    if (k !== "ArrowRight" && k !== "ArrowLeft" && k !== "Home" && k !== "End") return;
    e.preventDefault();
    const next = k === "Home" ? 0 : k === "End" ? tabs.length - 1 : (i + (k === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
    select(tabs[next], true);
  });
});

const statusEl = document.getElementById("copy-status");
async function copy(text: string, what: string) {
  try {
    await navigator.clipboard.writeText(text);
    if (statusEl) statusEl.textContent = `${what} copied.`;
  } catch {
    if (statusEl) statusEl.textContent = "Copy was blocked by the browser. Select the text and copy it manually.";
  }
  setTimeout(() => { if (statusEl) statusEl.textContent = ""; }, 3000);
}
document.getElementById("copy-md-btn")?.addEventListener("click", () => copy(document.getElementById("confluence-md")?.textContent ?? "", "Markdown"));
document.getElementById("copy-api-url-btn")?.addEventListener("click", (e) => {
  const url = (e.currentTarget as HTMLElement).dataset.url ?? "";
  copy(new URL(url, location.origin).toString(), "API URL");
});
