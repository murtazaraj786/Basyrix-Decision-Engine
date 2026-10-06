#!/usr/bin/env node
// Enforces the Basyrix UI rules in CLAUDE.md ("Design system and UI rules").
// No dependencies: `node scripts/check-design-rules.mjs` from the repo root.
//
// 1. Every product page shares the token block in design/tokens.css, inlined
//    verbatim (the app/ CSP only allows inline styles, so it cannot be a <link>).
// 2. None of the banned "vibecoded" patterns appear in any shipped surface.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const tokens = readFileSync(join(root, "design/tokens.css"), "utf8").trim();
const START = "/* basyrix-tokens:start (design/tokens.css, do not edit here) */";
const END = "/* basyrix-tokens:end */";

// Pages that must carry the shared token block. app/index.html is a bare redirect.
const TOKEN_PAGES = [
  ...readdirSync(join(root, "app"))
    .filter((f) => f.endsWith(".html") && f !== "index.html")
    .map((f) => `app/${f}`),
  "home/index.html",
  "frontends/shared/frontend.js",
];

// Every shipped UI surface the banned-pattern scan covers.
const SCAN_ROOTS = ["app", "home", "frontends", "marketing/app", "soc-response-atlas/src", "soc-response-atlas/tailwind.config.mjs", "secops/soc-monitor/frontend/src"];
const SCAN_EXT = /\.(html|css|js|mjs|ts|tsx|astro)$/;
const SKIP_DIR = new Set(["node_modules", "test", "dist", ".next", "downloads"]);

const BANNED = [
  { rule: "2 gradient text", re: /background-clip:\s*text/ },
  { rule: "6 glassmorphism", re: /backdrop-filter/ },
  { rule: "4 Inter font", re: /(["'\s,(]|family=)Inter(["'\s,:)]|$)/ },
  { rule: "19 Space Grotesk / Instrument Serif", re: /Space[ +]Grotesk|Instrument[ +]Serif/ },
  { rule: "18 serif accent font", re: /Iowan Old Style|Georgia|"serif"|'serif'/ },
  { rule: "1 purple accent", re: /--violet:|var\(--violet\)|#8B7FFF|#A78BFA/i, except: ["soc-response-atlas/tailwind.config.mjs", "soc-response-atlas/src/pages/attack/index.astro", "soc-response-atlas/src/pages/docs.astro"] },
  { rule: "13 cursor-following tilt", re: /rotate[XY]\(var\(--(panel-rotate|rx|ry)/ },
  { rule: "20 grain over gradient", re: /feTurbulence|grain\.(png|svg)|noise\.(png|svg)/ },
  { rule: "3rd-party fonts (system stack only)", re: /fonts\.googleapis\.com|next\/font/ },
  { rule: "10 Lucide or third-party icon kit (use design/icons)", re: /lucide|data-lucide|heroicons|fontawesome|material-icons/i },
  { rule: "3 emoji used as an icon (use design/icons)", re: /[\u{1F300}-\u{1FAFF}]|&#1[0-9]{5};/u, copyOnly: true, skipLine: /var EMOJI = /, except: ["app/test"] },
  { rule: "16 em dash in UI copy", re: /—|&mdash;|&#8212;/, copyOnly: true },
];

function walk(path, out = []) {
  const abs = join(root, path);
  const st = statSync(abs);
  if (st.isFile()) {
    if (SCAN_EXT.test(path)) out.push(path);
    return out;
  }
  for (const name of readdirSync(abs)) {
    if (SKIP_DIR.has(name)) continue;
    walk(join(path, name), out);
  }
  return out;
}

const isComment = (line) => /^\s*(\/\/|\/\*|\*|<!--|#\s|-\s)/.test(line);
const failures = [];

for (const page of TOKEN_PAGES) {
  const src = readFileSync(join(root, page), "utf8");
  const s = src.indexOf(START);
  const e = src.indexOf(END);
  if (s < 0 || e < 0) {
    failures.push(`${page}: missing shared token block (copy design/tokens.css between the basyrix-tokens markers)`);
    continue;
  }
  if (src.slice(s + START.length, e).trim() !== tokens) {
    failures.push(`${page}: token block differs from design/tokens.css`);
  }
}

for (const file of SCAN_ROOTS.flatMap((r) => walk(r))) {
  const lines = readFileSync(join(root, file), "utf8").split("\n");
  for (const { rule, re, except = [], copyOnly, skipLine } of BANNED) {
    if (except.includes(file)) continue;
    lines.forEach((line, i) => {
      if (copyOnly && isComment(line)) return;
      if (skipLine && skipLine.test(line)) return;
      if (re.test(line)) failures.push(`${relative(root, join(root, file))}:${i + 1}: rule ${rule}`);
    });
  }
}

if (failures.length) {
  console.error(`Design rule check failed (${failures.length}). See CLAUDE.md "Design system and UI rules".`);
  for (const f of failures) console.error("  " + f);
  process.exit(1);
}
console.log(`Design rules OK: ${TOKEN_PAGES.length} pages share design/tokens.css, no banned patterns.`);
