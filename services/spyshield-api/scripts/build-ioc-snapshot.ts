/**
 * Regenerates src/ioc-snapshot.json from the live feeds in src/feed-catalog.ts.
 *
 * The snapshot is what a fresh deployment matches against before its first scheduled refresh,
 * so Basyrix Shield detects real campaigns from the first request instead of returning "clean" against
 * an empty database. Runtime refreshes (cron + POST /spyshield/feeds/refresh) supersede it.
 *
 *   npm run snapshot
 */
import { readFileSync, writeFileSync } from "node:fs";
import { FEEDS } from "../src/feed-catalog.ts";
import { parseStixBundle } from "../src/stix.ts";

const out: Record<string, unknown> = {};
let total = 0;
for (const feed of FEEDS) {
  let bundle: unknown;
  if (feed.bundled) {
    bundle = JSON.parse(readFileSync(new URL(`../feeds/${feed.bundled}`, import.meta.url), "utf8"));
  } else {
    const res = await fetch(feed.url);
    if (!res.ok) throw new Error(`${feed.id}: HTTP ${res.status} from ${feed.url}`);
    bundle = await res.json();
  }
  const compact = parseStixBundle(bundle, feed.name);
  out[feed.id] = compact;
  total += compact.count;
  console.log(`${feed.id.padEnd(28)} ${String(compact.count).padStart(6)} indicators`);
}
const snapshot = { generated_at: new Date().toISOString(), total, feeds: out };
writeFileSync(new URL("../src/ioc-snapshot.json", import.meta.url), JSON.stringify(snapshot));
console.log(`wrote src/ioc-snapshot.json (${total} indicators)`);
