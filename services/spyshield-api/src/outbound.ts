/**
 * Where detections go besides the user's screen:
 *
 * - SecOps: enterprise detections become alerts in the Basyrix SecOps situation queue via
 *   secops-portal's existing ingest endpoint, so a compromised executive phone lands next to the
 *   rest of the tenant's incidents instead of in a separate console nobody watches.
 * - Webhooks: an enterprise can point an enrollment at any HTTPS endpoint of its own (a SIEM,
 *   another site). Each delivery is signed: X-SpyShield-Signature = sha256=HMAC(secret, ts.body).
 *
 * Both are best-effort and never fail the scan that triggered them.
 */
import type { Env } from "./env";
import type { ScanRecord } from "./store";
import type { Severity } from "./types";

const SEVERITY_CONFIDENCE: Record<string, number> = { compromised: 0.95, suspicious: 0.6, at_risk: 0.3, clean: 0.1 };

function topSeverity(scan: ScanRecord): Severity {
  return scan.result.findings[0]?.severity ?? "info";
}

export function secopsEvent(scan: ScanRecord, reason: "scan" | "retrohunt") {
  const families = scan.families.length ? scan.families.join(", ") : "unknown implant";
  const device = scan.device.label || scan.device.model || scan.platform;
  return {
    event_id: `spyshield-${scan.id}${reason === "retrohunt" ? `-retro-${Date.now()}` : ""}`,
    tenant_id: scan.tenant_id,
    customer_id: scan.tenant_id,
    timestamp: new Date().toISOString(),
    category: "threat",
    title:
      scan.verdict === "compromised"
        ? `Basyrix Shield: ${families} on ${device}`
        : `Basyrix Shield: suspicious activity on ${device}${reason === "retrohunt" ? " (retro-hunt)" : ""}`,
    severity: topSeverity(scan) === "critical" ? "critical" : topSeverity(scan) === "high" ? "high" : "medium",
    confidence: SEVERITY_CONFIDENCE[scan.verdict] ?? 0.5,
    source_systems: ["spyshield"],
    status: "active",
    summary: scan.result.summary,
    linked_records: {
      spyshield_scan_id: scan.id,
      platform: scan.platform,
      device,
      verdict: scan.verdict,
      families: scan.families,
      findings: scan.result.findings.slice(0, 10).map((f) => ({ id: f.id, title: f.title, severity: f.severity })),
    },
  };
}

/** The outcome of one delivery attempt, kept per enrollment and destination (store.recordDelivery)
 * so a fleet admin can see a broken SecOps link or webhook instead of detections vanishing. */
export interface Delivery {
  ok: boolean;
  /** HTTP status from the destination; null when it was never reached. */
  status: number | null;
  /** Plain-language reason, shown in the fleet UI. Never contains a secret. */
  detail: string;
}

const secopsDetail = (status: number) =>
  status === 401 ? "SecOps rejected the ingest key" : status >= 500 ? `SecOps error (HTTP ${status})` : `SecOps answered HTTP ${status}`;

async function postToSecops(env: Env, path: string, body: string): Promise<Delivery> {
  if (!env.SECOPS_PORTAL || !env.SECOPS_INGEST_KEY) return { ok: false, status: null, detail: "SecOps forwarding is not configured on this Worker" };
  try {
    const res = await env.SECOPS_PORTAL.fetch(`https://secops-portal${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": env.SECOPS_INGEST_KEY },
      body,
    });
    return res.ok ? { ok: true, status: res.status, detail: "Delivered to SecOps" } : { ok: false, status: res.status, detail: secopsDetail(res.status) };
  } catch {
    return { ok: false, status: null, detail: "Could not reach SecOps" };
  }
}

export const sendToSecops = (env: Env, scan: ScanRecord, reason: "scan" | "retrohunt" = "scan") =>
  postToSecops(env, "/ingest/torq/dashboard-event", JSON.stringify(secopsEvent(scan, reason)));

/** Proves the SecOps link (binding reachable, ingest key accepted) without creating an alert. */
export async function checkSecopsLink(env: Env): Promise<Delivery> {
  const d = await postToSecops(env, "/ingest/torq/verify", "{}");
  return d.ok ? { ...d, detail: "SecOps accepted the link" } : d;
}

export async function forwardToSecops(env: Env, scan: ScanRecord, reason: "scan" | "retrohunt" = "scan"): Promise<boolean> {
  return (await sendToSecops(env, scan, reason)).ok;
}

export async function signWebhook(secret: string, timestamp: string, body: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${timestamp}.${body}`));
  return `sha256=${[...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export async function sendWebhook(url: string, secret: string, payload: unknown, fetcher: typeof fetch = fetch): Promise<Delivery> {
  const body = JSON.stringify(payload);
  const ts = String(Math.floor(Date.now() / 1000));
  const host = (() => { try { return new URL(url).host; } catch { return "the webhook"; } })();
  try {
    const res = await fetcher(url, {
      method: "POST",
      headers: { "content-type": "application/json", "x-spyshield-timestamp": ts, "x-spyshield-signature": await signWebhook(secret, ts, body) },
      body,
    });
    return res.ok ? { ok: true, status: res.status, detail: `Delivered to ${host}` } : { ok: false, status: res.status, detail: `${host} answered HTTP ${res.status}` };
  } catch {
    return { ok: false, status: null, detail: `Could not reach ${host}` };
  }
}

export async function deliverWebhook(url: string, secret: string, payload: unknown, fetcher: typeof fetch = fetch): Promise<boolean> {
  return (await sendWebhook(url, secret, payload, fetcher)).ok;
}

/** Only public HTTPS endpoints. Workers can't reach private networks anyway, but rejecting
 * obvious internal targets up front gives a clear error instead of a silent failure. */
export function validWebhookUrl(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length > 2048) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return null;
    const h = u.hostname.toLowerCase();
    if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || /^(10|127|169\.254|192\.168)\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || h.includes(":")) return null;
    return u.toString();
  } catch {
    return null;
  }
}
