// Turn a blog post / advisory into a DRAFT threat report for analyst review.
//   node --experimental-strip-types scripts/ingest-report.ts <file|url|-> \
//        --id ACTOR-2026-01 --title "..." --published 2026-11-01 [--url ...] [--tlp CLEAR]
// IOCs are regex-extracted (refanged, private/benign filtered). TTPs are NOT
// guessed: add them by hand. Draft is reviewed:false, so no IOC rule is built
// until a human flips it after checking each indicator.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import YAML from "yaml";
import { ROOT } from "../engine/load.ts";
import { extractIocs } from "../engine/ioc.ts";

const argv = process.argv.slice(2);
const input = argv[0];
const flag = (n: string) => { const i = argv.indexOf(`--${n}`); return i > -1 ? argv[i + 1] : undefined; };
const id = flag("id"), title = flag("title"), published = flag("published");
if (!input || !id || !title || !published) {
  console.error("usage: ingest-report.ts <file|url|-> --id ID --title T --published YYYY-MM-DD [--url U] [--tlp CLEAR|GREEN|AMBER|RED]");
  process.exit(2);
}
let text: string;
if (/^https?:\/\//.test(input)) {
  const res = await fetch(input);
  if (!res.ok) throw new Error(`fetch ${input}: ${res.status}`);
  text = (await res.text()).replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]+>/g, " ");
} else text = input === "-" ? readFileSync(0, "utf8") : readFileSync(input, "utf8");

const out = join(ROOT, "content/intel", `${id}.yaml`);
if (existsSync(out)) { console.error(`${out} exists; refusing to overwrite`); process.exit(2); }
const iocs = extractIocs(text);
const doc = {
  id, title, url: flag("url") ?? (/^https?:/.test(input) ? input : undefined), published,
  tlp: flag("tlp") ?? "AMBER", reviewed: false,
  summary: "TODO: two sentences on what the actor did.",
  iocs: iocs.map((i) => ({ ...i, context: "TODO" })),
  ttps: [],
};
writeFileSync(out, "# DRAFT. Review every IOC (drop victims/benign infra), add ttps, set confidence,\n# then set reviewed: true. Unreviewed reports generate no IOC detections.\n" + YAML.stringify(doc));
const by = iocs.reduce<Record<string, number>>((a, i) => ((a[i.type] = (a[i.type] ?? 0) + 1), a), {});
console.log(`wrote ${out}\nextracted: ${JSON.stringify(by)}\nnext: review IOCs, add ttps, set reviewed: true, then npm run build:detections`);
