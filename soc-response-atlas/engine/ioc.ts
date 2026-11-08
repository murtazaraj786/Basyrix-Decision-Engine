import type { DetectionSpec } from "../schemas/detection-spec.ts";
import type { Ioc, ThreatReport } from "../schemas/threat-intel.ts";

// ---------- extraction (blog text -> candidate IOCs) ----------
export function refang(t: string): string {
  return t
    .replace(/hxxp/gi, "http").replace(/\[(?:\.|dot)\]|\((?:\.|dot)\)|\{\.\}/gi, ".")
    .replace(/\[:\]/g, ":").replace(/\[@\]|\[at\]/gi, "@").replace(/\[:\/\/\]/g, "://");
}
const PRIVATE_V4 = /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|22[4-9]\.|23\d\.|2[45]\d\.)/;
export const isPublicIPv4 = (ip: string) =>
  /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split(".").every((o) => +o <= 255) && !PRIVATE_V4.test(ip);

// Domains that appear in reports as references or victims, never as IOCs.
const BENIGN_DOMAINS = new Set([
  "microsoft.com", "windows.net", "github.com", "google.com", "mitre.org", "attack.mitre.org",
  "twitter.com", "x.com", "linkedin.com", "virustotal.com", "wikipedia.org", "cloudflare.com",
  "amazonaws.com", "azure.com", "office.com", "live.com", "example.com", "example.org",
]);
// Not exhaustive on purpose: a bare dotted word is only called a domain when its TLD is one real reports use.
// Reserved documentation TLDs (test, example, invalid) are accepted so sample and test material works.
const TLDS = new RegExp(`\\.(ac|accountant|ae|al|am|app|ar|art|asia|at|au|autos|az|ba|bar|bd|be|beauty|best|bg|bid|biz|boats|bond|br|buzz|by|ca|cam|cc|cf|cfd|ch|cl|click|cloud|club|cn|co|com|cricket|cyou|cz|date|de|dev|digital|dk|download|ee|eg|email|es|eu|example|faith|fi|fm|fr|fun|ga|gdn|ge|gl|gq|gr|hair|hk|homes|host|hr|hu|icu|id|ie|il|im|in|info|invalid|io|ir|is|it|jp|ke|kg|kim|kr|kz|li|life|link|live|lk|loan|lol|lt|lu|lv|ly|ma|makeup|mc|me|men|mk|ml|mobi|monster|mt|mx|my|name|net|network|ng|nl|no|np|nz|one|online|ooo|org|party|pe|ph|pics|pk|pl|press|pro|pt|pw|quest|racing|rest|review|ro|rocks|rs|ru|sbs|science|se|services|sg|shop|si|site|sk|skin|solutions|space|store|stream|su|support|surf|systems|tech|test|th|tj|tk|to|today|top|tr|trade|tv|tw|ua|uk|us|uz|ve|vip|vn|website|wiki|win|work|world|ws|xyz|yachts|za|zone)$`, 'i');

export function extractIocs(raw: string): Ioc[] {
  const t = refang(raw);
  const out = new Map<string, Ioc>();
  const add = (type: Ioc["type"], value: string) => {
    const v = type === "url" || type === "email" ? value : value.toLowerCase();
    out.set(`${type}:${v}`, { type, value: v, confidence: "medium" });
  };
  for (const m of t.matchAll(/\b[a-f0-9]{64}\b/gi)) add("sha256", m[0]);
  for (const m of t.matchAll(/\b[a-f0-9]{40}\b/gi)) add("sha1", m[0]);
  for (const m of t.matchAll(/\b[a-f0-9]{32}\b/gi)) add("md5", m[0]);
  for (const m of t.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) if (isPublicIPv4(m[0])) add("ip", m[0]);
  for (const m of t.matchAll(/\bhttps?:\/\/[^\s"'<>)\]]+/gi)) add("url", m[0].replace(/[.,;]+$/, ""));
  for (const m of t.matchAll(/\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/g)) add("email", m[0]);
  for (const m of t.matchAll(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi)) {
    const d = m[0].toLowerCase();
    if (!TLDS.test(d) || /^\d/.test(d.split(".").pop()!) || /\.(exe|dll|ps1|bat|js|vbs|zip|docx?|xlsx?|pdf)$/i.test(d)) continue;
    const apex = d.split(".").slice(-2).join(".");
    if (BENIGN_DOMAINS.has(d) || BENIGN_DOMAINS.has(apex)) continue;
    add("domain", d);
  }
  return [...out.values()];
}

// ---------- generation (reviewed IOCs -> detection specs) ----------
const today = () => new Date().toISOString().slice(0, 10);
const CONF_RANK = { low: 0, medium: 1, high: 2 } as const;
const bestConf = (g: Ioc[]) => g.reduce<keyof typeof CONF_RANK>((a, i) => (CONF_RANK[i.confidence] > CONF_RANK[a] ? i.confidence : a), "low");

export interface IocGenResult { specs: DetectionSpec[]; notes: string[] }

export function iocSpecs(report: ThreatReport): IocGenResult {
  const notes: string[] = [];
  if (!report.reviewed) return { specs: [], notes: [`${report.id}: reviewed=false, IOC detections not generated`] };

  const live = report.iocs.filter((i) => {
    if (i.valid_until && i.valid_until < today()) { notes.push(`expired ${i.type} ${i.value}`); return false; }
    if (i.type === "ip" && !isPublicIPv4(i.value)) { notes.push(`non-public ip dropped ${i.value}`); return false; }
    return true;
  });
  const by = (t: Ioc["type"]) => live.filter((i) => i.type === t);
  const fallbackTtp = report.ttps[0]?.technique_id;
  const specs: DetectionSpec[] = [];
  const base = {
    sub_techniques: [], status: "experimental" as const, references: report.url ? [report.url] : [],
    provenance: { kind: "ioc-generated" as const, report_id: report.id },
    schedule: { run_every: "1h" },
  };
  const sevFor = (g: Ioc[]) => (bestConf(g) === "high" ? "high" : "medium") as "high" | "medium";
  const fp = [`Indicators age quickly: confirm each hit is still attributable to ${report.actor ?? "the reported campaign"} (valid until review date).`];
  const mk = (suffix: string, p: Omit<DetectionSpec, "id" | "sub_techniques" | "status" | "references" | "provenance" | "schedule" | "false_positives" | "description" | "title"> & { title: string; description: string }) =>
    specs.push({ ...base, id: `ATL-IOC-${report.id}-${suffix}`, false_positives: fp, ...p } as DetectionSpec);

  const tech = (g: Ioc[], dflt: string | undefined) => g.find((i) => i.technique_id)?.technique_id ?? dflt;
  const intro = `Matches indicators from "${report.title}" (${report.published}${report.url ? ", " + report.url : ""}).`;

  const ips = by("ip");
  if (ips.length) {
    const v = ips.map((i) => i.value);
    mk("IP", {
      title: `Outbound connection to ${report.id} infrastructure (IP)`, description: `${intro} Endpoint connected to a listed IP.`,
      technique_id: tech(ips, "T1071")!, severity: sevFor(ips), source: "network.connection",
      logic: { kind: "match", where: { field: "destination.ip", op: "in", value: v } },
      entities: [{ type: "host", field: "host.name" }, { type: "ip", field: "destination.ip" }, { type: "account", field: "user.name" }],
      tests: [
        { name: "connects to listed IP", expect: "fire", events: [{ "destination.ip": v[0] }] },
        { name: "connects to unrelated public IP", expect: "suppress", events: [{ "destination.ip": "198.51.100.250" }] },
      ],
    });
  }
  const doms = by("domain");
  if (doms.length) {
    const v = doms.map((i) => i.value);
    mk("DOMAIN", {
      title: `Outbound connection to ${report.id} infrastructure (domain)`, description: `${intro} Endpoint connected to a listed domain or any subdomain.`,
      technique_id: tech(doms, "T1071")!, severity: sevFor(doms), source: "network.connection",
      logic: { kind: "match", where: { any: [
        { field: "destination.domain", op: "in", value: v },
        { field: "destination.domain", op: "endswith", value: v.map((d) => "." + d) },
      ] } },
      entities: [{ type: "host", field: "host.name" }, { type: "account", field: "user.name" }],
      tests: [
        { name: "exact listed domain", expect: "fire", events: [{ "destination.domain": v[0] }] },
        { name: "subdomain of listed domain", expect: "fire", events: [{ "destination.domain": `cdn.${v[0]}` }] },
        { name: "lookalike suffix must not match", expect: "suppress", events: [{ "destination.domain": `not${v[0]}` }] },
      ],
    });
  }
  const hashTypes = [["sha256", "process.hash.sha256"], ["sha1", "process.hash.sha1"], ["md5", "process.hash.md5"]] as const;
  const hashGroups = hashTypes.map(([t, f]) => ({ t, f, g: by(t) })).filter((x) => x.g.length);
  if (hashGroups.length) {
    const t = tech(hashGroups.flatMap((x) => x.g), fallbackTtp);
    if (!t) notes.push("hash IOCs skipped: no technique_id on IOCs and no ttps in report to inherit from");
    else {
      const all = hashGroups.flatMap((x) => x.g);
      mk("HASH", {
        title: `Execution of ${report.id} file hash`, description: `${intro} A process started from a file with a listed hash.`,
        technique_id: t, severity: sevFor(all), source: "endpoint.process_creation",
        logic: { kind: "match", where: { any: hashGroups.map(({ f, g }) => ({ field: f, op: "in" as const, value: g.map((i) => i.value) })) } },
        entities: [{ type: "host", field: "host.name" }, { type: "account", field: "user.name" }],
        tests: [
          { name: "listed hash executes", expect: "fire", events: [{ [hashGroups[0].f]: hashGroups[0].g[0].value }] },
          { name: "unlisted hash", expect: "suppress", events: [{ [hashGroups[0].f]: "0".repeat(hashGroups[0].g[0].value.length) }] },
        ],
      });
    }
  }
  for (const t of ["url", "email"] as const) if (by(t).length)
    notes.push(`${by(t).length} ${t} IOC(s) not compiled: no canonical logsource for ${t} yet (kept in report for hunting)`);
  return { specs, notes };
}
