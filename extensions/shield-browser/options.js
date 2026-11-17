"use strict";
const status = document.getElementById("status");
async function call(message) {
  const result = await chrome.runtime.sendMessage(message);
  if (result.error) throw new Error(result.error);
  status.textContent = result.configured ? "Connected. Policy " + result.version + ", " + result.mode + ". " + (result.error || "") + " Queued evidence: " + result.queued + "." : "Not connected. Enroll this browser to apply a policy.";
}
document.getElementById("enroll").onsubmit = async event => {
  event.preventDefault(); const button = event.target.querySelector("button"); button.disabled = true; status.textContent = "Connecting...";
  try { await call({ type: "configure", token: document.getElementById("token").value.trim() }); document.getElementById("token").value = ""; } catch (error) { status.textContent = error.message; } finally { button.disabled = false; }
};
document.getElementById("disconnect").onclick = () => call({ type: "disconnect" }).catch(e => { status.textContent = e.message; });
document.getElementById("refresh").onclick = () => call({ type: "status" }).catch(e => { status.textContent = e.message; });
call({ type: "status" }).catch(e => { status.textContent = e.message; });
