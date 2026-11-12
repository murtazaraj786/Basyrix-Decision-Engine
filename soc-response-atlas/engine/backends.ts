import type { DetectionSpec } from "../schemas/detection-spec.ts";
import type { RecommendationPack } from "../schemas/recommendation-pack.ts";

export type FieldType = "string" | "number" | "boolean";
export type Catalogue = Record<string, { description: string; fields: Record<string, FieldType> }>;

/** The slice of an Atlas pack the engine needs (small enough to ship to the browser). */
export type PackLite = Pick<RecommendationPack, "technique_id" | "name" | "tactics" | "false_positive_considerations">;

export interface SiemMapping {
  siem: string;
  language: string;
  /** `table` is the table, base search or index list; `filter` an optional extra condition (Elastic). */
  logsources: Record<string, { table: string; filter?: string; requires?: string; fields: Record<string, string> }>;
}

export interface CompileCtx {
  mapping: SiemMapping;
  pack: PackLite;
  atlasBase: string;
  /** Stable rule id, from ruleGuid(`atlas-detection:${spec.id}`). */
  ruleGuid: string;
}
export interface Artifact {
  siem: string;
  /** file name -> content */
  files: Record<string, string>;
  warnings: string[];
}
/** A SIEM backend. Throws UnsupportedError when a spec cannot be expressed
 *  for this SIEM (unmapped source/field) so it fails closed, never dead. */
export interface Backend {
  id: string;
  compile(spec: DetectionSpec, ctx: CompileCtx): Artifact;
}
export class UnsupportedError extends Error {}
