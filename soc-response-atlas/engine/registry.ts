import type { Backend } from "./backends.ts";
import { sentinel } from "./sentinel.ts";
import { splunk } from "./splunk.ts";
import { elastic } from "./elastic.ts";
import { sigma } from "./sigma.ts";

/** Every SIEM backend, in display order. `primary` must compile every authored spec (the build fails otherwise);
 *  the others record a reason when a spec cannot be expressed for them, and never emit a dead rule. */
export const BACKENDS: Backend[] = [sentinel, splunk, elastic, sigma];
export const PRIMARY = "sentinel";
export const SIEM_LABEL: Record<string, string> = { sentinel: "Microsoft Sentinel", splunk: "Splunk", elastic: "Elastic Security", sigma: "Sigma" };
/** Per-file view label and MIME type, by file-name suffix. */
export const FILE_VIEWS: [suffix: string, label: string, type: string][] = [
  [".kql", "KQL", "text/plain"], [".savedsearches.conf", "savedsearches.conf", "text/plain"], [".spl", "SPL", "text/plain"],
  [".elastic.json", "Kibana rule", "application/json"], [".ndjson", "Kibana import (.ndjson)", "application/x-ndjson"], [".esql", "ES|QL", "text/plain"],
  [".sigma.yml", "Sigma rule", "application/yaml"], [".json", "ARM template", "application/json"],
];
export const viewFor = (name: string) => FILE_VIEWS.find(([s]) => name.endsWith(s)) ?? [name, name, "text/plain"];
