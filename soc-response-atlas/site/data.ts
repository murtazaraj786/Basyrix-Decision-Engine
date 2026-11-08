import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import type { RecommendationPack } from "../schemas/recommendation-pack.ts";

export interface MatrixTechnique {
  technique_id: string; name: string; status: "grey" | "amber" | "purple";
  priority: "low" | "medium" | "high" | null; has_recommendation: boolean;
}
export interface MatrixTactic { id: string; name: string; techniques: MatrixTechnique[] }
export interface SearchEntry { technique_id: string; name: string; tactics: string[] }

export class ApiData {
  private root: string;
  constructor(root: string) { this.root = root; }
  private api = (...p: string[]) => join(this.root, "public/api", ...p);
  async matrix(): Promise<MatrixTactic[]> {
    return (JSON.parse(await readFile(this.api("matrix-enterprise.json"), "utf8")) as { tactics: MatrixTactic[] }).tactics;
  }
  async searchIndex(): Promise<SearchEntry[]> { return JSON.parse(await readFile(this.api("search-index.json"), "utf8")); }
  async techniqueIds(): Promise<string[]> {
    return (await readdir(this.api("recommendations"))).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5)).sort();
  }
  async pack(id: string): Promise<RecommendationPack> { return JSON.parse(await readFile(this.api("recommendations", `${id}.json`), "utf8")); }
  async confluence(id: string): Promise<string> { return readFile(this.api("confluence", `${id}.md`), "utf8"); }
}
