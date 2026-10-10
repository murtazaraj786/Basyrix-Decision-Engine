async function start() {
  const response = await fetch("/basyrix/config", { credentials: "same-origin", cache: "no-store" });
  if (!response.ok) throw new Error("God's Eye connection settings are unavailable");
  window.BASYRIX_CONFIG = await response.json();
  await import("../src/main.js");
}
start().catch(() => {
  const status = document.querySelector("#loading-screen .loader-status");
  if (status) status.textContent = "Unable to connect to Basyrix. Reload to retry.";
});
