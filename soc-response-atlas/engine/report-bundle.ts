import type { Ioc, ThreatReport } from "../schemas/threat-intel.ts";

// Saved-report documents and the export/import bundle. Imported files are untrusted input:
// everything is re-built field by field with limits, unknown keys are dropped, and URLs must be http(s).

export interface SavedReport { id: string; savedAt: string; report: ThreatReport }
export interface ReportBundle { schema: 1; exportedAt: string; reports: SavedReport[] }

// Kept in step with schemas/threat-intel.ts by a unit test (that module pulls in zod, which the browser does not need).
export const IOC_TYPES = ["ip", "domain", "sha256", "sha1", "md5", "url", "email"] as const;
const TLPS = ["CLEAR", "GREEN", "AMBER", "RED"] as const;
const CONF = ["low", "medium", "high"] as const;
export const LIMITS = { iocs: 5000, ttps: 200, str: 2000, summary: 5000, reports: 500, fileBytes: 10_000_000 } as const;

const str = (v: unknown, max: number): string | undefined => (typeof v === "string" && v.length <= max ? v : undefined);
const date = (v: unknown) => (typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : undefined);
const oneOf = <T extends readonly string[]>(list: T, v: unknown): T[number] | undefined => (typeof v === "string" && (list as readonly string[]).includes(v) ? (v as T[number]) : undefined);

export function sanitizeReport(x: unknown): ThreatReport | null {
  if (!x || typeof x !== "object") return null;
  const r = x as Record<string, unknown>;
  const id = typeof r.id === "string" && /^[A-Z0-9-]{1,64}$/.test(r.id) ? r.id : undefined;
  const title = str(r.title, LIMITS.str);
  const published = date(r.published);
  if (!id || !title || !published || !Array.isArray(r.iocs) || !Array.isArray(r.ttps)) return null;
  if (r.iocs.length > LIMITS.iocs || r.ttps.length > LIMITS.ttps) return null;
  const iocs: Ioc[] = [];
  for (const i of r.iocs as Record<string, unknown>[]) {
    const type = oneOf(IOC_TYPES, i?.type), value = str(i?.value, LIMITS.str);
    if (!type || !value) continue;
    iocs.push({
      type, value, confidence: oneOf(CONF, i.confidence) ?? "medium",
      ...(str(i.context, LIMITS.str) ? { context: str(i.context, LIMITS.str) } : {}),
      ...(typeof i.technique_id === "string" && /^T\d{4}$/.test(i.technique_id) ? { technique_id: i.technique_id } : {}),
      ...(date(i.valid_until) ? { valid_until: date(i.valid_until) } : {}),
    });
  }
  const ttps: ThreatReport["ttps"] = [];
  for (const t of r.ttps as Record<string, unknown>[]) {
    if (typeof t?.technique_id !== "string" || !/^T\d{4}$/.test(t.technique_id)) continue;
    ttps.push({ technique_id: t.technique_id, behaviour: str(t.behaviour, LIMITS.str) ?? "" });
  }
  const url = str(r.url, LIMITS.str);
  return {
    id, title, published,
    ...(url && /^https?:\/\//i.test(url) ? { url } : {}),
    ...(str(r.actor, 200) ? { actor: str(r.actor, 200) } : {}),
    tlp: oneOf(TLPS, r.tlp) ?? "AMBER", reviewed: true, sample: r.sample === true,
    summary: str(r.summary, LIMITS.summary) ?? "", iocs, ttps,
  };
}

export function makeBundle(reports: SavedReport[], now = new Date()): ReportBundle {
  return { schema: 1, exportedAt: now.toISOString(), reports };
}

export function parseBundle(text: string): { ok: true; reports: SavedReport[]; skipped: number } | { ok: false; error: string } {
  if (text.length > LIMITS.fileBytes) return { ok: false, error: "That file is too large to be a report export." };
  let data: unknown;
  try { data = JSON.parse(text); } catch { return { ok: false, error: "That file is not valid JSON." }; }
  const b = data as Partial<ReportBundle> | null;
  if (!b || b.schema !== 1 || !Array.isArray(b.reports)) return { ok: false, error: "That file is not an Atlas report export." };
  if (b.reports.length > LIMITS.reports) return { ok: false, error: `Too many reports (limit ${LIMITS.reports}).` };
  const reports: SavedReport[] = [];
  for (const s of b.reports) {
    const report = sanitizeReport((s as SavedReport | undefined)?.report);
    if (!report) continue;
    const at = typeof (s as SavedReport).savedAt === "string" && !Number.isNaN(Date.parse((s as SavedReport).savedAt)) ? (s as SavedReport).savedAt : new Date().toISOString();
    reports.push({ id: report.id, savedAt: at, report });
  }
  return { ok: true, reports, skipped: b.reports.length - reports.length };
}
