import type { DetectionSpec } from "../schemas/detection-spec.ts";
import type { RecommendationPack } from "../schemas/recommendation-pack.ts";
import type { SiemMapping } from "./load.ts";

export interface CompileCtx {
  mapping: SiemMapping;
  pack: RecommendationPack;
  atlasBase: string;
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
