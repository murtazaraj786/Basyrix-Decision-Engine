import { readdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { detectionSpecSchema, type DetectionSpec } from "../schemas/detection-spec.ts";
import { threatReportSchema, type ThreatReport } from "../schemas/threat-intel.ts";
import { recommendationPackSchema, type RecommendationPack } from "../schemas/recommendation-pack.ts";

export const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
export type FieldType = "string" | "number" | "boolean";
export type Catalogue = Record<string, { description: string; fields: Record<string, FieldType> }>;
export interface SiemMapping {
  siem: string;
  language: string;
  logsources: Record<string, { table: string; fields: Record<string, string> }>;
}

async function yamlFiles<T>(dir: string, parse: (raw: unknown, file: string) => T): Promise<T[]> {
  const names = (await readdir(join(ROOT, dir))).filter((n) => n.endsWith(".yaml")).sort();
  const out: T[] = [];
  for (const n of names) {
    const raw = YAML.parse(await readFile(join(ROOT, dir, n), "utf8"));
    out.push(parse(raw, n));
  }
  return out;
}

export const loadCatalogue = async (): Promise<Catalogue> =>
  YAML.parse(await readFile(join(ROOT, "content/logsources.yaml"), "utf8"));
export const loadMapping = async (siem: string): Promise<SiemMapping> =>
  YAML.parse(await readFile(join(ROOT, `content/siem/${siem}.yaml`), "utf8"));
export const loadSpecs = () =>
  yamlFiles<DetectionSpec>("content/detections", (r, f) => {
    const p = detectionSpecSchema.safeParse(r);
    if (!p.success) throw new Error(`${f}: ${p.error.message}`);
    return p.data;
  });
export const loadReports = () =>
  yamlFiles<ThreatReport>("content/intel", (r, f) => {
    const p = threatReportSchema.safeParse(r);
    if (!p.success) throw new Error(`${f}: ${p.error.message}`);
    return p.data;
  });
export async function loadPacks(): Promise<Map<string, RecommendationPack>> {
  const packs = await yamlFiles<RecommendationPack>("content/recommendations", (r, f) => {
    const p = recommendationPackSchema.safeParse(r);
    if (!p.success) throw new Error(`${f}: ${p.error.message}`);
    return p.data;
  });
  return new Map(packs.map((p) => [p.technique_id, p]));
}
