// Data-source extraction: which tables, indexes or data streams a query needs before it
// can return a single row. This is what lets Atlas say "this detection cannot fire in your
// estate" instead of letting a query validate, run clean and return zero rows forever.
//
// A requirement is a list of groups. Every group must be satisfied; a group is satisfied
// when ANY of its sources is present (a KQL union, an ES|QL FROM list, an EQL category's
// candidate indexes). The extractor never guesses: when it cannot find a source it says
// `resolved: false`, and the coverage view reports "unknown", never "covered".

export type SourceKind = "table" | "asim" | "function" | "index" | "sourcetype" | "datamodel" | "pattern";
export interface Group { any: string[]; kind: SourceKind }
export interface Requirement {
  groups: Group[];
  /** false when no source could be identified (search *, externaldata only, unparsed dialect). */
  resolved: boolean;
  /** true when sources were inferred (EQL event category -> default Elastic integration indexes). */
  inferred: boolean;
  notes: string[];
}

const IDENT = /[A-Za-z_][A-Za-z0-9_]*/y;

// ---------------------------------------------------------------- KQL

const KQL_NOT_SOURCES = new Set([
  "print", "range", "datatable", "externaldata", "evaluate", "materialize", "toscalar", "view", "dynamic",
  "let", "set", "declare", "pattern", "alias", "search", "find", "true", "false", "null", "ago", "now",
  "union", "join", "lookup", "on", "kind", "where", "project", "extend", "summarize", "by", "and", "or", "not",
]);
const ASIM = /^(_?Im_|_?ASim|im[A-Z])/;

// Tables Usage can list. Anything else that is not *_CL may be a solution parser function
// (OktaSSO, ClarotyEvent, ApacheHTTPServer...): those never appear in Usage, so a missing one
// is "unknown", not "cannot fire". Wildcards (Device*) are matched against the inventory as-is.
const KNOWN_TABLES = new Set(`AADManagedIdentitySignInLogs AADNonInteractiveUserSignInLogs AADProvisioningLogs AADRiskyServicePrincipals AADRiskyUsers AADServicePrincipalRiskEvents AADServicePrincipalSignInLogs AADUserRiskEvents ABAPAuditLog ADFSSignInLogs ADOAuditLogs AGWAccessLogs AGWFirewallLogs AGWPerformanceLogs AlertEvidence AlertInfo Anomalies ASimAuditEventLogs ASimAuthenticationEventLogs ASimDnsActivityLogs ASimFileEventLogs ASimNetworkSessionLogs ASimProcessEventLogs ASimRegistryEventLogs ASimUserManagementActivityLogs ASimWebSessionLogs AuditLogs AWSCloudTrail AWSCloudWatch AWSGuardDuty AWSSecurityHubFindings AWSVPCFlow AZFWApplicationRule AZFWDnsQuery AZFWFlowTrace AZFWIdpsSignature AZFWNatRule AZFWNetworkRule AZFWThreatIntel AzureActivity AzureDiagnostics AzureMetrics BehaviorAnalytics BehaviorEntities BehaviorInfo CloudAppEvents CommonSecurityLog ConfidentialWatchlist ContainerLog ContainerLogV2 DataverseActivity DeviceEvents DeviceFileCertificateInfo DeviceFileEvents DeviceImageLoadEvents DeviceInfo DeviceLogonEvents DeviceNetworkEvents DeviceNetworkInfo DeviceProcessEvents DeviceRegistryEvents DeviceTvmSoftwareInventory DeviceTvmSoftwareVulnerabilities DnsEvents DnsInventory EmailAttachmentInfo EmailEvents EmailPostDeliveryEvents EmailUrlInfo Event ExchangeAdminAuditLogs GCPAuditLogs GCPCloudDNS Heartbeat IdentityDirectoryEvents IdentityInfo IdentityLogonEvents IdentityQueryEvents KubeEvents KubePodInventory LAQueryLogs MicrosoftAzureBastionAuditLogs MicrosoftGraphActivityLogs MicrosoftPurviewInformationProtection NetworkAccessTraffic NetworkSessions OfficeActivity Operation PowerBIActivity PowerPlatformAdminActivity ProtectionStatus SecurityAlert SecurityBaseline SecurityEvent SecurityIncident SecurityNestedRecommendation SecurityRecommendation SentinelAudit SentinelHealth SigninLogs StorageBlobLogs Syslog ThreatIntelIndicators ThreatIntelligenceIndicator ThreatIntelObjects Update UrlClickEvents Usage UserAccessAnalytics UserPeerAnalytics VMConnection W3CIISLog Watchlist WindowsEvent WindowsFirewall CopilotActivity OktaV2_CL`.split(/\s+/).map((t) => t.toLowerCase()));
export const isKnownTable = (n: string) => /_CL$/i.test(n) || n.includes("*") || KNOWN_TABLES.has(n.toLowerCase());

/** Removes comments and string literals (contents only), keeping offsets meaningful for parsing. */
export function stripKql(q: string): string {
  let out = "";
  for (let i = 0; i < q.length;) {
    const c = q[i], n = q[i + 1];
    if (c === "/" && n === "/") { while (i < q.length && q[i] !== "\n") i++; continue; }
    if (c === "`" && q.startsWith("```", i)) { const e = q.indexOf("```", i + 3); i = e < 0 ? q.length : e + 3; out += '""'; continue; }
    if ((c === "@" || c === "h" || c === "H") && (n === '"' || n === "'") && !/[A-Za-z0-9_]/.test(q[i - 1] ?? "")) {
      // verbatim @"..." / obfuscated h"..." literal: no escapes
      const e = q.indexOf(n, i + 2); i = e < 0 ? q.length : e + 1; out += '""'; continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < q.length && q[j] !== c) j += q[j] === "\\" ? 2 : 1;
      i = j + 1; out += '""'; continue;
    }
    out += c; i++;
  }
  return out;
}

/** Index of the bracket closing the one at `open`, or -1. */
function closing(s: string, open: number): number {
  const o = s[open], cl = o === "(" ? ")" : o === "{" ? "}" : "]";
  let d = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === o) d++;
    else if (s[i] === cl && --d === 0) return i;
  }
  return -1;
}
function splitTop(s: string, sep: string): string[] {
  const parts: string[] = []; let d = 0, start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "(" || c === "{" || c === "[") d++;
    else if (c === ")" || c === "}" || c === "]") d--;
    else if (c === sep && d === 0) { parts.push(s.slice(start, i)); start = i + 1; }
  }
  parts.push(s.slice(start));
  return parts;
}
const blank = (s: string, a: number, b: number) => s.slice(0, a) + " ".repeat(b - a) + s.slice(b);

interface KqlRef { name: string; call: boolean }

/** Sources referenced by one KQL expression (a statement or a let body). */
function kqlExpr(src: string, lets: Set<string>, out: Group[], notes: Set<string>) {
  let s = src;
  const add = (refs: KqlRef[]) => {
    const names: string[] = []; let kind: SourceKind = "table";
    for (const r of refs) {
      if (lets.has(r.name) || KQL_NOT_SOURCES.has(r.name.toLowerCase())) continue;
      if (r.name === "_GetWatchlist") { notes.add("uses a watchlist (_GetWatchlist): an empty watchlist makes the rule inert"); continue; }
      if (ASIM.test(r.name)) kind = "asim";
      else if (r.call || !isKnownTable(r.name)) kind = kind === "asim" ? kind : "function";
      names.push(r.name);
    }
    if (names.length) out.push({ any: names, kind });
  };
  const refAt = (i: number): KqlRef | null => {
    while (/\s/.test(s[i] ?? "")) i++;
    IDENT.lastIndex = i;
    const m = IDENT.exec(s);
    if (!m) return null;
    let j = i + m[0].length; while (/\s/.test(s[j] ?? "")) j++;
    return { name: m[0], call: s[j] === "(" };
  };

  // union [params] A, B*, (subquery) -- one any-of group; parenthesised operands recurse.
  for (let m; (m = /\bunion\b/.exec(s));) {
    let i = m.index + 5;
    const params = /^(\s+(?:kind|withsource|isfuzzy|hint\.\w+)\s*=\s*[\w.]+)*/.exec(s.slice(i))!;
    i += params[0].length;
    let end = i, d = 0;
    for (; end < s.length; end++) { const c = s[end]; if (c === "(") d++; else if (c === ")") { if (!d) break; d--; } else if ((c === "|" || c === ";") && !d) break; }
    // isfuzzy=true tolerates missing operands, so any one present operand yields rows: one any-of group.
    // Without it, a missing operand is a resolution error, so every operand is required.
    const fuzzy = /isfuzzy\s*=\s*true/i.test(params[0]);
    const refs: KqlRef[] = [];
    for (const part of splitTop(s.slice(i, end), ",")) {
      const t = part.trim();
      if (t.startsWith("(")) {
        const sub: Group[] = [];
        kqlExpr(t.slice(1, closing(t, 0) > 0 ? closing(t, 0) : t.length), lets, sub, notes);
        if (fuzzy) sub.forEach((g) => g.any.forEach((n) => refs.push({ name: n, call: g.kind !== "table" })));
        else out.push(...sub);
        continue;
      }
      const w = /^([A-Za-z_][\w]*\*?)/.exec(t);
      if (w) { const r = { name: w[1], call: /^\w+\s*\(/.test(t) }; if (fuzzy) refs.push(r); else add([r]); }
    }
    if (fuzzy) add(refs);
    s = blank(s, m.index, end);
  }
  // join / lookup: right side required, except kinds that keep left rows when the right is empty.
  for (let m; (m = /\b(join|lookup)\b((?:\s+(?:kind|hint\.\w+|withsource)\s*=\s*[\w.]+)*)\s*/.exec(s));) {
    const kind = /kind\s*=\s*(\w+)/.exec(m[2])?.[1]?.toLowerCase() ?? (m[1] === "lookup" ? "leftouter" : "innerunique");
    const optional = /^left(outer|anti|antisemi)$|^anti$/.test(kind);
    let i = m.index + m[0].length, end = i;
    if (s[i] === "(") {
      end = closing(s, i); if (end < 0) end = s.length;
      if (!optional) kqlExpr(s.slice(i + 1, end), lets, out, notes);
      end++;
    } else {
      const r = refAt(i);
      if (r && !optional) add([r]);
      end = i + (r?.name.length ?? 0);
    }
    s = blank(s, m.index, end);
  }
  // Head of the expression, after any wrapping ( / materialize( / toscalar( / view () {.
  const head = /^\s*(?:(?:materialize|toscalar)\s*\(|view\s*\([^)]*\)\s*\{|\()*\s*/.exec(s)!;
  const h = refAt(head[0].length);
  // A lower-case call at the head (tostring(, iff(, pack_array() is a scalar builtin, not a source.
  if (h && !(h.call && /^[a-z_0-9]+$/.test(h.name) && !ASIM.test(h.name))) {
    if (h.name === "search" || h.name === "find") notes.add(`${h.name} across tables: sources cannot be determined statically`);
    else if (h.name === "externaldata") notes.add("externaldata: needs outbound HTTP from the workspace");
    else add([h]);
  }
  // Nested subqueries anywhere else: "(Table | ...", e.g. toscalar(...) or "in (T | project x)".
  for (const m of s.matchAll(/\(\s*([A-Za-z_]\w*)\s*\|/g)) if (m.index! > head[0].length) add([{ name: m[1], call: false }]);
}

export function kqlSources(query: string): Requirement {
  const notes = new Set<string>();
  const s = stripKql(query);
  const stmts = splitTop(s, ";").map((x) => x.trim()).filter(Boolean);
  const lets = new Set<string>();
  for (const st of stmts) { const m = /^let\s+([A-Za-z_]\w*)\s*=/.exec(st); if (m) lets.add(m[1]); }
  const groups: Group[] = [];
  for (const st of stmts) {
    const m = /^let\s+[A-Za-z_]\w*\s*=\s*([\s\S]*)$/.exec(st);
    const body = m ? m[1] : st;
    // let x = scalar / dynamic / datatable / function definition: only tabular bodies carry sources.
    if (m && /^\s*(dynamic|datatable|range|print|ago|now|\d|"|\[)/.test(body)) { if (/^\s*externaldata/.test(body)) notes.add("externaldata: needs outbound HTTP from the workspace"); continue; }
    if (m && /^\s*\([^)]*:\s*\w+/.test(body)) continue; // let f = (p:string) { ... } function definition
    kqlExpr(body, lets, groups, notes);
  }
  if (/\bexternaldata\b/.test(s)) notes.add("externaldata: needs outbound HTTP from the workspace");
  return finish(groups, notes, false);
}

// ---------------------------------------------------------------- SPL

export function splSources(query: string): Requirement {
  const notes = new Set<string>();
  const s = query.replace(/```[\s\S]*?```/g, " ");
  const groups: Group[] = [];
  const vals = (key: string) => [...s.matchAll(new RegExp(`\\b${key}\\s*=\\s*("([^"]+)"|[^\\s|)]+)`, "gi"))].map((m) => (m[2] ?? m[1]).trim());
  const idx = vals("index"), st = vals("sourcetype"), dm = vals("datamodel").map((d) => d.split(".")[0]);
  for (const m of s.matchAll(/\|\s*(?:datamodel|from\s+datamodel:?)\s*"?([A-Za-z_]+)/gi)) dm.push(m[1]);
  if (idx.length) groups.push({ any: [...new Set(idx)], kind: "index" });
  if (st.length) groups.push({ any: [...new Set(st)], kind: "sourcetype" });
  if (dm.length) groups.push({ any: [...new Set(dm)].map((d) => `datamodel:${d}`), kind: "datamodel" });
  for (const m of s.matchAll(/\binputlookup\s+(\S+)/gi)) notes.add(`lookup ${m[1]}: must exist and hold rows`);
  if (!groups.length) notes.add("no index, sourcetype or data model named: the search runs over your default indexes");
  return finish(groups, notes, false);
}

// ---------------------------------------------------------------- Elastic (ES|QL, EQL, KQL-for-Kibana)

/** Default Elastic integration index patterns per EQL event category (the patterns prebuilt rules ship with). */
const EQL_CATEGORY: Record<string, string[]> = {
  process: ["logs-endpoint.events.process-*", "logs-windows.sysmon_operational-*", "winlogbeat-*", "logs-system.security-*", "logs-auditd_manager.auditd-*", "auditbeat-*", "logs-crowdstrike.fdr-*", "logs-sentinel_one_cloud_funnel.*", "logs-m365_defender.event-*"],
  network: ["logs-endpoint.events.network-*", "logs-windows.sysmon_operational-*", "packetbeat-*", "winlogbeat-*", "auditbeat-*"],
  file: ["logs-endpoint.events.file-*", "logs-windows.sysmon_operational-*", "winlogbeat-*", "auditbeat-*", "logs-auditd_manager.auditd-*"],
  registry: ["logs-endpoint.events.registry-*", "logs-windows.sysmon_operational-*", "winlogbeat-*", "logs-m365_defender.event-*"],
  library: ["logs-endpoint.events.library-*", "logs-windows.sysmon_operational-*"],
  web: ["logs-endpoint.events.network-*", "logs-nginx.access-*", "logs-apache.access-*", "logs-iis.access-*", "packetbeat-*"],
  configuration: ["logs-github.audit-*", "logs-endpoint.events.*"],
  dns: ["logs-endpoint.events.network-*", "logs-windows.sysmon_operational-*", "packetbeat-*"],
  authentication: ["logs-system.security-*", "logs-windows.forwarded-*", "winlogbeat-*", "logs-system.auth-*"],
  iam: ["logs-system.security-*", "logs-windows.forwarded-*", "winlogbeat-*"],
  api: ["logs-endpoint.events.api-*"],
};

export function elasticSources(query: string): Requirement {
  const notes = new Set<string>();
  const s = query.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/^\s*\/\/.*$/gm, " ").trim();
  const groups: Group[] = [];
  const from = /^FROM\s+([\s\S]+?)(?=\s+METADATA\b|\s*\||$)/i.exec(s);
  if (from) {
    groups.push({ any: from[1].split(",").map((x) => x.trim().replace(/^"|"$/g, "")).filter(Boolean), kind: "pattern" });
    return finish(groups, notes, false);
  }
  // Most specific first: a dataset names exactly one integration's data stream.
  const ds = new Set<string>();
  for (const m of s.matchAll(/\b(?:event|data_stream)\.dataset\s*(?::|==|\bin\b)\s*(\([^)]*\)|"[^"]+"|[a-z0-9_.]+)/gi))
    for (const v of m[1].replace(/[()]/g, "").split(/,|\bor\b/i)) { const t = v.trim().replace(/^"|"$/g, ""); if (/^[a-z0-9_.]+$/i.test(t)) ds.add(`logs-${t}-*`); }
  if (ds.size) {
    groups.push({ any: [...ds], kind: "pattern" });
    notes.add("data stream taken from the dataset the query filters on");
    return finish(groups, notes, false);
  }
  // Event category: EQL "<category> where ..." / "sequence [<category> where ...]", or Kibana KQL event.category:x.
  const cats = new Set<string>();
  for (const m of s.matchAll(/(?:^|\[)\s*(\w+)\s+where\b/g)) cats.add(m[1].toLowerCase());
  for (const m of s.matchAll(/\bevent\.category\s*(?::|==|\bin\b)\s*(\([^)]*\)|"[^"]+"|\w+)/gi))
    for (const v of m[1].replace(/[()]/g, "").split(/,|\bor\b/i)) { const t = v.trim().replace(/^"|"$/g, "").toLowerCase(); if (t) cats.add(t); }
  // "any where ... event.category in (file, process)" is decided by the categories named, not "any".
  if (cats.size > 1) cats.delete("any");
  if (cats.size) {
    const pats = new Set<string>(); let unmapped = false;
    for (const c of cats) {
      if (c === "any") { notes.add('"any where" with no category or dataset can match any index'); unmapped = true; continue; }
      const p = EQL_CATEGORY[c];
      if (p) p.forEach((x) => pats.add(x)); else { notes.add(`event category "${c}" has no default index mapping`); unmapped = true; }
    }
    // Categories joined by "or"/"in" are alternatives; one candidate index pattern list covers them.
    if (pats.size && !unmapped) {
      groups.push({ any: [...pats], kind: "pattern" });
      notes.add("indexes inferred from the event category (the patterns Elastic's prebuilt rules use); your rule may target others");
      return finish(groups, notes, true);
    }
    return finish([], notes, true);
  }
  // Kibana KQL with only host.os.type / event.type: an endpoint rule over some index we cannot name.
  notes.add("no FROM, dataset or event category: the rule's index patterns were not kept with this query");
  return finish(groups, notes, false);
}

function finish(groups: Group[], notes: Set<string>, inferred: boolean): Requirement {
  const seen = new Set<string>();
  const uniq = groups.filter((g) => { const k = g.kind + ":" + [...g.any].sort().join(","); if (seen.has(k)) return false; seen.add(k); return true; });
  return { groups: uniq, resolved: uniq.length > 0, inferred, notes: [...notes] };
}

// ---------------------------------------------------------------- matching against an inventory

/** Case-insensitive glob (* and ?) match. */
export function glob(pattern: string, name: string): boolean {
  const re = new RegExp("^" + pattern.toLowerCase().replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
  return re.test(name.toLowerCase());
}

export interface Inventory { names: Set<string>; asimDeployed: boolean }

/** Normalises pasted inventory text (CSV, TSV, a JSON array, portal export, _cat/indices) to source names. */
export function parseInventory(text: string): string[] {
  const out = new Set<string>();
  const trimmed = text.trim();
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      const walk = (v: unknown): void => {
        if (typeof v === "string") out.add(v);
        else if (Array.isArray(v)) v.forEach(walk);
        else if (v && typeof v === "object") {
          const o = v as Record<string, unknown>;
          for (const k of ["DataType", "Table", "TableName", "name", "index", "sourcetype", "data_stream"]) if (typeof o[k] === "string") out.add(o[k] as string);
          if (Array.isArray(o.data_streams)) walk(o.data_streams); if (Array.isArray(o.rows)) walk(o.rows); if (Array.isArray(o.tables)) walk(o.tables);
        }
      };
      walk(JSON.parse(trimmed));
      return clean(out);
    } catch { /* not JSON: fall through to text */ }
  }
  for (const line of text.split(/\r?\n/)) {
    for (const cell of line.split(/[,\t;|]| {2,}/)) {
      const v = cell.trim().replace(/^"|"$/g, "");
      if (/^(datamodel:)?[A-Za-z_.][\w.:\-*/]*$/.test(v)) out.add(v);
    }
  }
  return clean(out);
}
const HEADER = /^(datatype|table|tablename|index|sourcetype|count|count_|mb|sum_quantity|billablegb|size|health|status|uuid|pri|rep|docs\.count|docs\.deleted|store\.size|pri\.store\.size|open|green|yellow|red|true|false|name|_time)$/i;
function clean(set: Set<string>): string[] {
  const out = new Set<string>();
  for (let v of set) {
    v = v.trim();
    if (!v || HEADER.test(v) || /^\d/.test(v)) continue;
    // Elastic backing index -> data stream: .ds-logs-x-default-2026.11.01-000001 -> logs-x-default
    v = v.replace(/^\.ds-/, "").replace(/-\d{4}\.\d{2}\.\d{2}-\d{6}$/, "");
    out.add(v);
  }
  return [...out].sort();
}

/** fires: every source present. likely: present, but the sources were inferred (EQL category).
 *  cannot: a definite table/index is missing. unknown: not determinable, or only a possible
 *  parser function is missing (Usage never lists functions). */
export type Verdict = "fires" | "likely" | "cannot" | "unknown";

/** Whether one requirement is met by the inventory; `missing` lists the unmet groups. */
export function check(req: Requirement, inv: Inventory): { verdict: Verdict; missing: Group[] } {
  if (!req.resolved) return { verdict: "unknown", missing: [] };
  const lower = new Set([...inv.names].map((n) => n.toLowerCase()));
  const has = (g: Group, name: string) => {
    if (g.kind === "asim" && inv.asimDeployed) return true;
    if (name.includes("*") || name.includes("?")) return [...lower].some((n) => glob(name, n));
    if (lower.has(name.toLowerCase())) return true;
    // An index name in a query may itself be matched by a wildcard the analyst pasted (e.g. edr*).
    return [...lower].some((n) => n.includes("*") && glob(n, name));
  };
  const missing = req.groups.filter((g) => !g.any.some((n) => has(g, n)));
  if (!missing.length) return { verdict: req.inferred ? "likely" : "fires", missing };
  // A missing function may simply be a deployed parser the inventory cannot show.
  return { verdict: missing.every((g) => g.kind === "function") ? "unknown" : "cannot", missing };
}
