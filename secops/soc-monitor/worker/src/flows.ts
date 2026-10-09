/**
 * Where an alert's traffic came from and went to, so the threat map can draw situations as
 * source-to-destination arcs instead of loose dots.
 *
 * Pure. Reads an alert's `linked_records`:
 *   - Explicit direction wins: src/source/client/caller IP keys are the source, dst/destination/
 *     server/target keys are the destination.
 *   - Otherwise an external party (ip, domain, url) and an internal asset (host, user, account)
 *     are paired, and the direction is inferred from what the alert says happened: a beacon,
 *     download, exfiltration or page visit is outbound; a sign-in, API call, scan or delivered
 *     message is inbound. Inferred flows are marked as such, so the map never presents a guess as
 *     a recorded fact.
 * Private and loopback addresses are internal. Documentation and carrier-grade NAT ranges are
 * external but can't be located, so they are kept off the map rather than placed somewhere wrong.
 */
import type { DashboardEvent } from "./store";

export type EndKind = "ip" | "domain" | "url" | "host" | "user" | "account";

export interface FlowEnd {
  kind: EndKind;
  value: string;
  internal: boolean;
  /** False for addresses no geolocation can honestly place (documentation ranges, CGNAT). */
  locatable: boolean;
}

export interface AlertFlow {
  alert_id: string;
  src: FlowEnd;
  dst: FlowEnd;
  basis: "recorded" | "inferred";
}

const norm = (k: string) => k.toLowerCase().replace(/[\s_.-]/g, "");

const SRC_IP = new Set(["srcip", "sourceip", "src", "source", "sourceaddress", "srcaddr", "clientip", "callerip", "remoteip", "attackerip", "senderip", "originip"]);
const DST_IP = new Set(["dstip", "destinationip", "dst", "destination", "destinationaddress", "dstaddr", "destip", "serverip", "targetip"]);
const EXTERNAL: Record<string, EndKind> = { ip: "ip", ipaddress: "ip", domain: "domain", fqdn: "domain", url: "url" };
const INTERNAL: Record<string, EndKind> = {
  host: "host", hostname: "host", device: "host", devicename: "host", computer: "host", computername: "host", machine: "host",
  user: "user", username: "user", userprincipalname: "user", upn: "user", accountupn: "user",
  awsaccount: "account", account: "account", subscription: "account", project: "account",
};

const OUTBOUND = /beacon|\bc2\b|command and control|outbound|exfil|download|upload|visited|opened a|opened the|phishing page|connect(ed|ion) to|dns (query|lookup)|callback/i;

function ipv4Parts(v: string): number[] | null {
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  return p.every((n) => n <= 255) ? p : null;
}

/** RFC 1918, loopback, link-local and IPv6 ULA/link-local: inside the organisation. */
export function isPrivateIp(v: string): boolean {
  const p = ipv4Parts(v);
  if (p) return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254);
  const l = v.toLowerCase();
  return l === "::1" || l.startsWith("fc") || l.startsWith("fd") || l.startsWith("fe80");
}

/** Documentation ranges (RFC 5737) and carrier-grade NAT: public-looking, but no real location. */
export function isUnlocatableIp(v: string): boolean {
  const p = ipv4Parts(v);
  if (!p) return false;
  return (p[0] === 192 && p[1] === 0 && p[2] === 2) || (p[0] === 198 && p[1] === 51 && p[2] === 100) || (p[0] === 203 && p[1] === 0 && p[2] === 113) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || p[0] === 0 || p[0] >= 224;
}

function values(raw: unknown): string[] {
  const list = Array.isArray(raw) ? raw : [raw];
  return list.filter((v): v is string | number => typeof v === "string" || typeof v === "number").map((v) => String(v).trim()).filter(Boolean);
}

function ipEnd(value: string): FlowEnd {
  const internal = isPrivateIp(value);
  return { kind: "ip", value, internal, locatable: !internal && !isUnlocatableIp(value) };
}

function externalEnd(kind: EndKind, value: string): FlowEnd {
  if (kind === "ip") return ipEnd(value);
  const v = kind === "url" ? value : value.toLowerCase();
  // .example, .test, .invalid and .localhost are reserved and never resolve.
  const host = kind === "url" ? (() => { try { return new URL(value).hostname; } catch { return ""; } })() : v;
  const reserved = /\.(example|test|invalid|localhost)$/i.test(host);
  return { kind, value: v, internal: false, locatable: !!host && !reserved };
}

const key = (e: FlowEnd) => `${e.kind}|${e.value}`;

export function alertFlows(event: Pick<DashboardEvent, "event_id" | "title" | "summary" | "category" | "linked_records">): AlertFlow[] {
  const srcs: FlowEnd[] = [];
  const dsts: FlowEnd[] = [];
  const external: FlowEnd[] = [];
  const internal: FlowEnd[] = [];
  for (const [rawKey, raw] of Object.entries(event.linked_records ?? {})) {
    const k = norm(rawKey);
    for (const v of values(raw)) {
      if (SRC_IP.has(k)) srcs.push(ipEnd(v));
      else if (DST_IP.has(k)) dsts.push(ipEnd(v));
      else if (EXTERNAL[k]) {
        const end = externalEnd(EXTERNAL[k], v);
        (end.internal ? internal : external).push(end);
      } else if (INTERNAL[k]) internal.push({ kind: INTERNAL[k], value: INTERNAL[k] === "user" ? v.toLowerCase() : v, internal: true, locatable: false });
    }
  }

  const out: AlertFlow[] = [];
  const seen = new Set<string>();
  const add = (src: FlowEnd, dst: FlowEnd, basis: AlertFlow["basis"]) => {
    const id = `${key(src)}>${key(dst)}`;
    if (key(src) === key(dst) || seen.has(id) || out.length >= 6) return;
    seen.add(id);
    out.push({ alert_id: event.event_id, src, dst, basis });
  };

  if (srcs.length && dsts.length) {
    for (const s of srcs) for (const d of dsts) add(s, d, "recorded");
    return out;
  }
  // One recorded side: pair it with whatever is on the other side.
  if (srcs.length) {
    const others = [...external, ...internal];
    for (const s of srcs) for (const d of others.length ? others : []) add(s, d, "recorded");
    return out;
  }
  if (dsts.length) {
    const others = [...internal, ...external];
    for (const d of dsts) for (const s of others) add(s, d, "recorded");
    return out;
  }
  if (!external.length) return out;
  const anchor = internal.find((e) => e.kind === "host") ?? internal.find((e) => e.kind === "account") ?? internal.find((e) => e.kind === "user") ?? { kind: "account" as const, value: "your environment", internal: true, locatable: false };
  const outbound = OUTBOUND.test(`${event.title} ${event.summary}`);
  // A URL is the same place as its domain; draw one arc, not two.
  const ext = external.filter((e) => !(e.kind === "url" && external.some((d) => d.kind === "domain" && e.value.includes(`//${d.value}`))));
  for (const e of ext) (outbound ? add(anchor, e, "inferred") : add(e, anchor, "inferred"));
  return out;
}
