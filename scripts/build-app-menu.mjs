#!/usr/bin/env node
// Inlines the shared app menu (design/app-menu/app-menu.html) into every app page that has a
// header button for it. The app/ CSP is inline-only, so like the tokens and icons the menu is
// copied into each page between markers rather than loaded from a file.
//
//   node scripts/build-app-menu.mjs           write every page
//   node scripts/build-app-menu.mjs --check   fail if any page is out of date (CI)
//
// A page opts in by having an element with `data-appmenu-open` (the header button). The block
// goes immediately before </body>.

import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const check = process.argv.includes("--check");
const START = "<!-- basyrix-appmenu:start (design/app-menu/app-menu.html via scripts/build-app-menu.mjs) -->";
const END = "<!-- basyrix-appmenu:end -->";
const block = `${START}\n${readFileSync(join(root, "design/app-menu/app-menu.html"), "utf8").trim()}\n${END}`;

const pages = readdirSync(join(root, "app")).filter((f) => f.endsWith(".html")).map((f) => `app/${f}`);
let stale = 0;
let count = 0;
for (const page of pages) {
  const path = join(root, page);
  const html = readFileSync(path, "utf8");
  const wants = html.includes("data-appmenu-open");
  const start = html.indexOf(START);
  const end = html.indexOf(END);
  let next = html;
  if (start !== -1 && end !== -1) {
    next = wants ? html.slice(0, start) + block + html.slice(end + END.length) : html.slice(0, start) + html.slice(end + END.length).replace(/^\n/, "");
  } else if (wants) {
    const at = html.lastIndexOf("</body>");
    if (at === -1) throw new Error(`${page}: no </body> to put the app menu before`);
    next = html.slice(0, at) + block + "\n" + html.slice(at);
  }
  if (wants) count++;
  if (next !== html) {
    stale++;
    if (check) console.error(`${page}: app menu out of date (run node scripts/build-app-menu.mjs)`);
    else writeFileSync(path, next);
  }
}
if (check && stale) process.exit(1);
console.log(check ? `App menu OK: ${count} pages in sync.` : `App menu written to ${count} pages (${stale} changed).`);
