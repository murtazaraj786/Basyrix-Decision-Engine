/**
 * Sample situations for a workspace that has no alerts yet, so an analyst can see the queue,
 * Bashir's recall, the verdict lean, intel matches and the policy gate working before a real
 * source is connected.
 *
 * Pure: builds the alerts; index.ts ingests them through the normal correlation path, closes the
 * historical ones and records their verdicts. Every sample is marked twice -- its event id starts
 * with "sample-" and its source systems include SAMPLE_SOURCE -- so removing them is exact and they
 * can never be mistaken for real alerts. The people and company are fictional; the C2 and phishing
 * values are taken from the live feeds at load time, so intel recall finds real matches.
 */
import type { Verdict } from "./bashir";
import type { DashboardEvent } from "./store";

export const SAMPLE_SOURCE = "basyrix-sample";
export const SAMPLE_CUSTOMER = "sample";

export interface SampleIntel {
  c2Ip: string | null;
  c2Domain: string | null;
  phishUrl: string | null;
}

export interface SampleAlert {
  event: DashboardEvent;
  /** When the alert happened; correlation runs as of this time. */
  at: Date;
  /** Historical situations are closed with this analyst verdict after ingest. */
  closeWith?: Verdict;
}

const DAY = 86_400_000;
const MIN = 60_000;

export function buildSampleAlerts(tenantId: string, now: Date, intel: SampleIntel): SampleAlert[] {
  // Fallbacks are documentation addresses (RFC 5737) and reserved names: still a working demo of
  // grouping and recall, just without feed matches.
  const c2Ip = intel.c2Ip ?? "203.0.113.66";
  const c2Domain = intel.c2Domain ?? "update-cdn.example";
  const phishUrl = intel.phishUrl ?? "https://login-verify.example/office";
  const phishHost = (() => {
    try {
      return new URL(phishUrl).hostname;
    } catch {
      return "login-verify.example";
    }
  })();
  const torExit = "185.220.101.42";
  const vpnEgress = "198.51.100.24";

  let n = 0;
  const alert = (
    agoMs: number,
    fields: { category: string; title: string; severity: string; confidence: number; sources: string[]; summary: string; records: Record<string, unknown> },
    closeWith?: Verdict
  ): SampleAlert => {
    const at = new Date(now.getTime() - agoMs);
    n += 1;
    return {
      at,
      closeWith,
      event: {
        event_id: `sample-${tenantId}-${n}`,
        tenant_id: tenantId,
        timestamp: at.toISOString(),
        customer_id: SAMPLE_CUSTOMER,
        category: fields.category,
        title: fields.title,
        severity: fields.severity,
        confidence: fields.confidence,
        source_systems: [...fields.sources, SAMPLE_SOURCE],
        status: "active",
        summary: `Sample: ${fields.summary}`,
        linked_records: fields.records,
      },
    };
  };

  const vpnTravel = (agoDays: number, user: string, verdict?: Verdict) =>
    alert(
      agoDays * DAY,
      { category: "identity", title: "Impossible travel after VPN reconnect", severity: "medium", confidence: 0.62, sources: ["entra"], summary: "Sign-in from the corporate VPN egress minutes after a home sign-in.", records: { user, ip: vpnEgress } },
      verdict
    );

  return [
    // ---- history: closed, with the verdicts Bashir learns from ----
    alert(9 * DAY, { category: "identity", title: "Token replay from Tor exit node", severity: "critical", confidence: 0.91, sources: ["sentinel", "entra"], summary: "OIDC token used from a Tor exit 6 minutes after issue.", records: { user: "j.okafor@northwind.co", ip: torExit } }, "true_positive"),
    alert(12 * DAY, { category: "threat", title: "Beacon to known C2 from finance workstation", severity: "high", confidence: 0.86, sources: ["defender"], summary: "60-second beacon interval to a feed-listed C2.", records: { host: "fin-ws-087", ip: c2Ip } }, "true_positive"),
    alert(11 * DAY, { category: "email", title: "Bulk mailbox rule change by IT automation", severity: "low", confidence: 0.4, sources: ["defender-o365"], summary: "Service account applied a retention rule to 40 mailboxes.", records: { user: "svc-exchange@northwind.co" } }, "benign"),
    vpnTravel(15, "a.chen@northwind.co", "false_positive"),
    vpnTravel(17, "r.patel@northwind.co", "false_positive"),
    vpnTravel(19, "l.martin@northwind.co", "false_positive"),
    vpnTravel(21, "s.novak@northwind.co", "false_positive"),
    vpnTravel(23, "d.osei@northwind.co", "false_positive"),

    // ---- open now ----
    alert(19 * MIN, { category: "identity", title: "Impossible travel: token reuse from two countries", severity: "critical", confidence: 0.94, sources: ["sentinel", "entra"], summary: "Sign-in from a Tor exit 9 minutes after London, same OIDC token.", records: { user: "j.okafor@northwind.co", ip: torExit } }),
    alert(12 * MIN, { category: "identity", title: "Impossible travel: token reuse from two countries", severity: "critical", confidence: 0.94, sources: ["sentinel", "entra"], summary: "Same token, repeated alert.", records: { user: "j.okafor@northwind.co", ip: torExit } }),
    alert(4 * MIN, { category: "identity", title: "Token replay against Graph API", severity: "high", confidence: 0.88, sources: ["entra"], summary: "Mail.Read scope, 312 requests from the same token.", records: { user: "j.okafor@northwind.co" } }),
    alert(44 * MIN, { category: "threat", title: "Beaconing to known C2 infrastructure", severity: "high", confidence: 0.88, sources: ["defender", "misp"], summary: "Fixed-interval beacon to a destination listed by the C2 feeds.", records: { host: "fin-ws-114", ip: c2Ip, domain: c2Domain } }),
    vpnTravel(1 / 24, "m.rossi@northwind.co"),
    alert(70 * MIN, { category: "email", title: "Mailbox rule forwarding invoices externally", severity: "high", confidence: 0.81, sources: ["defender-o365"], summary: "New inbox rule forwards messages containing 'invoice' to an external address.", records: { user: "ap-team@northwind.co" } }),
    alert(26 * MIN, { category: "threat", title: "User opened a phishing page", severity: "high", confidence: 0.84, sources: ["defender"], summary: "Browser visited a page listed by the phishing feeds.", records: { user: "k.ito@northwind.co", url: phishUrl, domain: phishHost } }),
  ].sort((a, b) => a.at.getTime() - b.at.getTime());
}
