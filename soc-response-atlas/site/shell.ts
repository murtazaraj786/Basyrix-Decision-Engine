import { readFileSync } from "node:fs";
import { join } from "node:path";

export const esc = (v: unknown): string =>
  String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export const arrow = '<i class="bxi bxi-arrow-right" aria-hidden="true"></i>';

// Same-origin scripts only. JSON data blocks are not executed, so they are allowed.
const CSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'";

export interface Menu { style: string; script: string; markup: string }

/** Splits the shared app menu (design/app-menu/app-menu.html) into CSS, JS and markup so CSS and JS ship as cached files. */
export function loadMenu(repoRoot: string): Menu {
  const src = readFileSync(join(repoRoot, "design/app-menu/app-menu.html"), "utf8");
  const style = /<style>([\s\S]*?)<\/style>/.exec(src)?.[1] ?? "";
  const script = /<script>([\s\S]*?)<\/script>/.exec(src)?.[1] ?? "";
  const markup = src.replace(/<style>[\s\S]*?<\/style>/, "").replace(/<script>[\s\S]*?<\/script>/, "").trim();
  if (!style || !script || !markup.includes('id="appmenu"')) throw new Error("design/app-menu/app-menu.html changed shape; update site/shell.ts");
  return { style, script, markup };
}

const NAV: [string, string, string][] = [
  ["matrix", "/attack", "Matrix"],
  ["coverage", "/coverage", "Coverage"],
  ["detections", "/detections", "Detections"],
  ["docs", "/docs", "Docs"],
  ["api", "/api/index.json", "API"],
];

export interface PageOpts {
  title: string;
  description?: string;
  body: string;
  nav?: string;
  scripts?: string[];
}

export function renderPage(o: PageOpts, menu: Menu): string {
  const desc = o.description ?? "Turn MITRE ATT&CK techniques into SOC-ready response guidance and SIEM detections.";
  const nav = NAV.map(([key, href, label]) => `<a href="${href}"${o.nav === key ? ' aria-current="page"' : ""}>${label}</a>`).join("");
  const scripts = ["/assets/appmenu.js", ...(o.scripts ?? [])].map((s) => `<script src="${s}" defer></script>`).join("\n");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<meta name="description" content="${esc(desc)}">
<title>Basyrix | ${esc(o.title)}</title>
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="stylesheet" href="/assets/atlas.css">
</head>
<body>
<header class="site-header">
  <div class="shell site-header__row">
    <button class="appmenu-btn" type="button" data-appmenu-open aria-haspopup="dialog" aria-controls="appmenu" aria-label="All Basyrix apps" title="All Basyrix apps"><i class="bxi bxi-menu"></i></button>
    <a class="brand" href="/" aria-label="Basyrix Atlas home"><img src="/basyrix-logo.png" alt="" width="24" height="24"><span class="brand__name">Basyrix</span><span class="brand__sep"></span><span class="brand__product">Atlas</span></a>
    <nav class="site-nav" aria-label="Atlas">${nav}</nav>
  </div>
</header>
<main class="shell">
${o.body}
</main>
<footer class="site-footer"><div class="shell">Basyrix Atlas. MITRE ATT&amp;CK and D3FEND response guidance, and detections generated from it.</div></footer>
${menu.markup}
${scripts}
</body>
</html>
`;
}
