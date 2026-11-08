import type { ThreatReport } from "../schemas/threat-intel.ts";
import { UnsupportedError, type Catalogue, type PackLite, type SiemMapping } from "./backends.ts";
import { iocSpecs } from "./ioc.ts";
import { validateSpec } from "./validate.ts";
import { runTests, type TestResult } from "./evaluate.ts";
import { renderPseudo } from "./pseudo.ts";
import { sentinel } from "./sentinel.ts";
import { ruleGuid } from "./guid.ts";

/** Everything the generator needs, as plain JSON (built at site build time, embedded in the page). */
export interface EngineData {
  catalogue: Catalogue;
  mapping: SiemMapping;
  packs: Record<string, PackLite>;
  authored: Record<string, { id: string; title: string }[]>;
}

export interface RuleResult {
  id: string;
  title: string;
  technique_id: string;
  severity: string;
  problems: string[];
  tests: TestResult[];
  pseudo: string;
  kql?: string;
  arm?: string;
  warnings: string[];
  unsupported?: string;
}

export interface CoverageRow {
  technique_id: string;
  name: string;
  behaviour: string;
  covered_by: { id: string; title: string }[];
  gap: boolean;
}

export interface Generated { rules: RuleResult[]; notes: string[]; coverage: CoverageRow[] }

/** Report -> IOC detections (validated, tested, compiled for Sentinel) plus TTP coverage. Pure and async only for Web Crypto. */
export async function generateFromReport(report: ThreatReport, data: EngineData, atlasBase: string): Promise<Generated> {
  const packs = new Map(Object.entries(data.packs));
  const gen = iocSpecs({ ...report, reviewed: true });
  const rules: RuleResult[] = [];
  for (const spec of gen.specs) {
    const pack = packs.get(spec.technique_id);
    const base = { id: spec.id, title: spec.title, technique_id: spec.technique_id, severity: spec.severity, warnings: [] as string[] };
    const problems = validateSpec(spec, data.catalogue, packs);
    if (problems.length || !pack) {
      rules.push({ ...base, problems: problems.length ? problems : [`technique ${spec.technique_id} has no Atlas pack`], tests: [], pseudo: "" });
      continue;
    }
    const tests = runTests(spec);
    const pseudo = renderPseudo(spec, pack.name);
    try {
      const art = sentinel.compile(spec, { mapping: data.mapping, pack, atlasBase, ruleGuid: await ruleGuid(`atlas-detection:${spec.id}`) });
      rules.push({ ...base, problems: [], tests, pseudo, kql: art.files[`${spec.id}.kql`], arm: art.files[`${spec.id}.json`], warnings: art.warnings });
    } catch (e) {
      if (!(e instanceof UnsupportedError)) throw e;
      rules.push({ ...base, problems: [], tests, pseudo, unsupported: e.message });
    }
  }
  const coverage = report.ttps.map((t) => {
    const covered = data.authored[t.technique_id] ?? [];
    return { technique_id: t.technique_id, name: packs.get(t.technique_id)?.name ?? t.technique_id, behaviour: t.behaviour, covered_by: covered, gap: covered.length === 0 };
  });
  return { rules, notes: gen.notes, coverage };
}
