import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import type { RecommendationPack } from "../../schemas/recommendation-pack";

// astro build bundles this module under dist/, so import.meta.url no longer
// reflects the source tree — resolve from the project root (cwd) instead,
// which is where `npm run build`/`dev` always invoke astro from.
const API_DIR = join(process.cwd(), "public/api");

export async function listTechniqueIds(): Promise<string[]> {
  const files = await readdir(join(API_DIR, "recommendations"));
  return files.filter((f) => f.endsWith(".json")).map((f) => f.replace(/\.json$/, ""));
}

export async function loadRecommendationPack(techniqueId: string): Promise<RecommendationPack> {
  const raw = await readFile(join(API_DIR, "recommendations", `${techniqueId}.json`), "utf8");
  return JSON.parse(raw) as RecommendationPack;
}

export async function loadConfluenceMarkdown(techniqueId: string): Promise<string> {
  return readFile(join(API_DIR, "confluence", `${techniqueId}.md`), "utf8");
}

export interface MatrixTechnique {
  technique_id: string;
  name: string;
  status: "grey" | "amber" | "purple";
  priority: "low" | "medium" | "high" | null;
  has_recommendation: boolean;
  has_kql: boolean;
  has_confluence: boolean;
}

export interface MatrixTactic {
  id: string;
  name: string;
  techniques: MatrixTechnique[];
}

export async function loadMatrix(): Promise<MatrixTactic[]> {
  const raw = await readFile(join(API_DIR, "matrix-enterprise.json"), "utf8");
  return (JSON.parse(raw) as { tactics: MatrixTactic[] }).tactics;
}
