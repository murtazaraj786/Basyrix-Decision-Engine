import { canAccess } from "../../services/shared/auth/permissions.ts";

function matchesPrefix(pathname, prefixes = []) {
  return prefixes.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`));
}

function matchesStartsWith(pathname, prefixes = []) {
  return prefixes.some((prefix) => pathname.startsWith(prefix));
}

function matchesExact(pathname, paths = []) {
  return paths.includes(pathname);
}

function cloneForPath(request, pathname, method = request.method) {
  const url = new URL(request.url);
  url.pathname = pathname;
  url.search = "";
  return new Request(url.toString(), { ...request, method });
}

function canonicalAssetPath(page) {
  if (page === "/index.html") return "/";
  if (page.endsWith(".html")) return page.slice(0, -".html".length);
  return page;
}

async function fetchAsset(request, env, pathname = null) {
  if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") {
    return Response.json({ detail: "ASSETS binding is not configured" }, { status: 502 });
  }

  const assetRequest = pathname ? cloneForPath(request, pathname) : request;
  try {
    return await env.ASSETS.fetch(assetRequest);
  } catch (error) {
    const message = error instanceof Error ? error.message : "unknown asset error";
    return Response.json({ detail: "asset fetch failed", message }, { status: 502 });
  }
}

async function decorateHtmlResponse(response) {
  const contentType = response.headers.get("content-type") || "";
  if (!contentType.includes("text/html")) return response;

  // Injected into every frontend's raw HTML at the Worker layer (this file doesn't know
  // each page's specific header markup -- automation.html/council.html/monitor.html use a
  // static ".hdr" bar, fabric.html's header is built client-side by JS, and the Atlas
  // site has its own layout entirely). A fixed-position element is the one placement that
  // works identically everywhere. It used to sit bottom-right, disconnected from the rest of
  // the header's buttons and overlapping page content (e.g. the SecOps 2D map's own
  // zoom/attribution controls in that same corner) -- moved to top-right instead, in line
  // with the header row's own right-aligned buttons (nav links, "Log in", etc.).
  const wheel = [
    '<style id="basyrix-profile-wheel-css">',
    '.basyrix-profile-wheel{position:fixed;right:16px;bottom:16px;z-index:2147483647;width:40px;height:40px;border-radius:8px;',
    'display:flex;align-items:center;justify-content:center;background:#0F1117;color:#E2E8F0;text-decoration:none;font:700 15px/1 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;',
    'border:1px solid #1E2D40}',
    '.basyrix-profile-wheel:hover{background:#161B26;border-color:#2E4460}',
    '@media(max-width:640px){.basyrix-profile-wheel{right:12px;bottom:12px;width:44px;height:44px}}',
    '</style>',
    '<a class="basyrix-profile-wheel" href="/settings" title="Profile and settings" aria-label="Profile and settings"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><path d="M13 4h4v4h-4zM7 10h4v4H7zM15 16h4v4h-4z"/></svg></a>',
  ].join("");

  const html = await response.text();
  // Pages with their own settings button in the header (data-basyrix-settings) get nothing extra.
  // The floating button is only a fallback for pages that have no header slot for it.
  if (html.includes("data-basyrix-settings")) {
    const headers = new Headers(response.headers);
    headers.delete("content-length");
    return new Response(html, { status: response.status, statusText: response.statusText, headers });
  }
  const decorated = html.includes("</body>") ? html.replace("</body>", wheel + "</body>") : html + wheel;
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  return new Response(decorated, { status: response.status, statusText: response.statusText, headers });
}

async function servePage(request, env, page) {
  const response = await fetchAsset(request, env, canonicalAssetPath(page));
  if (request.method === "HEAD") {
    return new Response(null, { status: response.status, statusText: response.statusText, headers: response.headers });
  }
  return decorateHtmlResponse(response);
}

function wantsHtml(request) {
  const accept = request.headers.get("accept") || "";
  return accept.includes("text/html") || accept.includes("*/*");
}

function settingsPageResponse(connectorSettings, connectionSetup = false) {
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Basyrix | ${connectionSetup ? "Connection setup" : "Settings"}</title>
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
/* basyrix-tokens:start (design/tokens.css, do not edit here) */:root{--bg:#0A0C10;--surface:#0F1117;--surface2:#161B26;--surface3:#1E2433;--border:#1E2D40;--cyan:#37C3EC;--brand-ice:#C9F7FF;--brand-cyan:#3CCFF2;--brand-blue:#2A7BE0;--brand-navy:#0F45A6;--icon-paint:linear-gradient(180deg,#3CCFF2 0%,#2A7BE0 100%);--green:#10B981;--amber:#F59E0B;--red:#EF4444;--text:#E2E8F0;--muted:#8391A7;--dim:#94A3B8;--font-sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;--font-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--radius:8px}/* basyrix-tokens:end *//* basyrix-icons:start (design/icons/icons.json via scripts/build-icons.mjs) */.bxi{display:inline-block;width:1em;height:1em;flex-shrink:0;vertical-align:-.14em;background:var(--icon-paint,currentColor);-webkit-mask:var(--bxi) center/contain no-repeat;mask:var(--bxi) center/contain no-repeat}.bxi.bxi-warning,.bxi.bxi-ok,.bxi.bxi-check,.bxi.bxi-close,.bxi.bxi-block,.bxi.bxi-empty,.bxi.bxi-siren,.bxi-plain .bxi,.bxi.bxi-plain,[style*="color"]>.bxi{background:currentColor}.bxi-trigger{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M13 2.5 5.5 13H11l-1 8.5L18.5 11H13z'/%3E%3C/svg%3E")}.bxi-reason{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 12h6.5M9.5 12l4-6.5H21M9.5 12l4 6.5H21'/%3E%3Cpath d='M3 10.5h3v3H3z'/%3E%3C/svg%3E")}.bxi-gate{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 2.5l8.5 5v9l-8.5 5-8.5-5v-9z'/%3E%3Cpath d='M8 12h8'/%3E%3C/svg%3E")}.bxi-action{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 4h16v16H4z'/%3E%3Cpath d='M10 8.5v7l5.5-3.5z'/%3E%3C/svg%3E")}.bxi-audit{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M6 3h9l4 4v14H6z'/%3E%3Cpath d='M15 3v4h4M9 12h7M9 16h7'/%3E%3C/svg%3E")}.bxi-canvas{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 4h18v16H3z'/%3E%3Cpath d='M9 4v16M15 4v16'/%3E%3C/svg%3E")}.bxi-dsl{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M8 6l-5 6 5 6M16 6l5 6-5 6M13.5 5l-3 14'/%3E%3C/svg%3E")}.bxi-policy{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M5 3h11l3 3v15H5z'/%3E%3Cpath d='M9 13h6v4.5H9z'/%3E%3Cpath d='M10.5 13v-2a1.5 1.5 0 0 1 3 0v2'/%3E%3C/svg%3E")}.bxi-compliance{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M6 3h9l4 4v14H6z'/%3E%3Cpath d='M15 3v4h4'/%3E%3Cpath d='M9 14l2.5 2.5L16 12'/%3E%3C/svg%3E")}.bxi-baselines{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 2.5l8.5 5v9l-8.5 5-8.5-5v-9z'/%3E%3Cpath d='M8.5 12l2.5 2.5 4.5-5'/%3E%3C/svg%3E")}.bxi-automation{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 3h6v6H3zM15 15h6v6h-6z'/%3E%3Cpath d='M9 6h4v12h2'/%3E%3C/svg%3E")}.bxi-council{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5zM5 16a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5zM19 16a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5z'/%3E%3Cpath d='M10.7 7.8 6.3 16.2M13.3 7.8l4.4 8.4M7.5 18.5h9'/%3E%3C/svg%3E")}.bxi-secops{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 2.5l8.5 5v9l-8.5 5-8.5-5v-9z'/%3E%3Cpath d='M12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6z'/%3E%3C/svg%3E")}.bxi-atlas{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 6l6-3 6 3 6-3v15l-6 3-6-3-6 3z'/%3E%3Cpath d='M9 3v15M15 6v15'/%3E%3C/svg%3E")}.bxi-login{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M14 4h6v16h-6M3 12h11M10 8l4 4-4 4'/%3E%3C/svg%3E")}.bxi-lock{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M5 11h14v10H5z'/%3E%3Cpath d='M8 11V7a4 4 0 0 1 8 0v4'/%3E%3C/svg%3E")}.bxi-cross-engine{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 8h15M15 4l4 4-4 4M20 16H5M9 12l-4 4 4 4'/%3E%3C/svg%3E")}.bxi-delete{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 6h16M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7M14 10v7'/%3E%3C/svg%3E")}.bxi-add{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 4v16M4 12h16'/%3E%3C/svg%3E")}.bxi-close{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M5 5l14 14M19 5 5 19'/%3E%3C/svg%3E")}.bxi-warning{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3 22 20H2z'/%3E%3Cpath d='M12 9v5M12 16.5v1.5'/%3E%3C/svg%3E")}.bxi-ok{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z'/%3E%3Cpath d='M8 12.5l2.7 2.7L16 10'/%3E%3C/svg%3E")}.bxi-arrow-right{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 12h15M13 6l6 6-6 6'/%3E%3C/svg%3E")}.bxi-arrow-left{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M20 12H5M11 6l-6 6 6 6'/%3E%3C/svg%3E")}.bxi-arrow-up{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 20V5M6 11l6-6 6 6'/%3E%3C/svg%3E")}.bxi-arrow-down{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 4v15M6 13l6 6 6-6'/%3E%3C/svg%3E")}.bxi-external{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M7 17 17 7M9 7h8v8'/%3E%3C/svg%3E")}.bxi-back{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M15 5l-7 7 7 7'/%3E%3C/svg%3E")}.bxi-check{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4.5 12.5l5 5L19.5 7'/%3E%3C/svg%3E")}.bxi-settings{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1'/%3E%3Cpath d='M13 4h4v4h-4zM7 10h4v4H7zM15 16h4v4h-4z'/%3E%3C/svg%3E")}.bxi-play{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M7 4.5v15L19 12z'/%3E%3C/svg%3E")}.bxi-pause{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M7 5h3v14H7zM14 5h3v14h-3z'/%3E%3C/svg%3E")}.bxi-refresh{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M20 12a8 8 0 1 1-2.34-5.66L20 8.5'/%3E%3Cpath d='M20 3.5v5h-5'/%3E%3C/svg%3E")}.bxi-ai{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3l2 7 7 2-7 2-2 7-2-7-7-2 7-2z'/%3E%3C/svg%3E")}.bxi-engine{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M6 6h12v12H6z'/%3E%3Cpath d='M9.5 9.5h5v5h-5z'/%3E%3Cpath d='M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3'/%3E%3C/svg%3E")}.bxi-clock{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z'/%3E%3Cpath d='M12 7v5l3.5 2'/%3E%3C/svg%3E")}.bxi-empty{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z'/%3E%3Cpath d='M6 18 18 6'/%3E%3C/svg%3E")}.bxi-more{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4.5 12h1M11.5 12h1M18.5 12h1'/%3E%3C/svg%3E")}.bxi-mail{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 5h18v14H3z'/%3E%3Cpath d='M3 5l9 7 9-7'/%3E%3C/svg%3E")}.bxi-attach{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M20 11.5l-8 8a5 5 0 0 1-7-7l8.5-8.5a3.5 3.5 0 0 1 5 5L10 17.5a2 2 0 0 1-3-3l7.5-7.5'/%3E%3C/svg%3E")}.bxi-key{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M7 8a4 4 0 1 1 0 8 4 4 0 0 1 0-8z'/%3E%3Cpath d='M11 12h10M18 12v4M21 12v3'/%3E%3C/svg%3E")}.bxi-unlock{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M5 11h14v10H5z'/%3E%3Cpath d='M8 11V7a4 4 0 0 1 7.7-1.5'/%3E%3C/svg%3E")}.bxi-image{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 4h18v16H3z'/%3E%3Cpath d='M3 16l5-5 4 4 3-3 6 6'/%3E%3Cpath d='M15.5 8h1v1h-1z'/%3E%3C/svg%3E")}.bxi-video{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 6h13v12H3z'/%3E%3Cpath d='M16 10l5-3v10l-5-3'/%3E%3C/svg%3E")}.bxi-audio{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M9 18V5l11-2v13'/%3E%3Cpath d='M6 15a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM17 13a3 3 0 1 1 0 6 3 3 0 0 1 0-6z'/%3E%3C/svg%3E")}.bxi-send{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 11 21 3l-8 18-2-8z'/%3E%3Cpath d='M11 13 21 3'/%3E%3C/svg%3E")}.bxi-inbox{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 13l3-9h12l3 9v7H3z'/%3E%3Cpath d='M3 13h5l1.5 3h5L16 13h5'/%3E%3C/svg%3E")}.bxi-edit{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 20h4L19 9l-4-4L4 16z'/%3E%3Cpath d='M13 7l4 4'/%3E%3C/svg%3E")}.bxi-block{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z'/%3E%3Cpath d='M5.6 5.6l12.8 12.8'/%3E%3C/svg%3E")}.bxi-archive{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 4h18v5H3z'/%3E%3Cpath d='M5 9v11h14V9M10 13h4'/%3E%3C/svg%3E")}.bxi-folder{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 5h7l2 3h9v12H3z'/%3E%3C/svg%3E")}.bxi-reply{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M10 5 4 11l6 6'/%3E%3Cpath d='M4 11h10a6 6 0 0 1 6 6v2'/%3E%3C/svg%3E")}.bxi-forward{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M14 5l6 6-6 6'/%3E%3Cpath d='M20 11H10a6 6 0 0 0-6 6v2'/%3E%3C/svg%3E")}.bxi-eye{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z'/%3E%3Cpath d='M12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6z'/%3E%3C/svg%3E")}.bxi-phone{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M7 2.5h10v19H7z'/%3E%3Cpath d='M11 18.5h2'/%3E%3C/svg%3E")}.bxi-android{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M5 11h14v9H5z'/%3E%3Cpath d='M7 11a5 5 0 0 1 10 0M8 4.5l1.5 2.5M16 4.5 14.5 7M9 15h.5M14.5 15h.5'/%3E%3C/svg%3E")}.bxi-signal{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M11.5 11.5h1v1h-1z'/%3E%3Cpath d='M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.5 5.5a9 9 0 0 0 0 13M18.5 5.5a9 9 0 0 1 0 13'/%3E%3C/svg%3E")}.bxi-link{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1 1'/%3E%3Cpath d='M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1-1'/%3E%3C/svg%3E")}.bxi-highlight{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M15 3l6 6-9 9H6v-6z'/%3E%3Cpath d='M3 21h18'/%3E%3C/svg%3E")}.bxi-align-left{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 6h16M4 10h10M4 14h16M4 18h10'/%3E%3C/svg%3E")}.bxi-align-center{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 6h16M7 10h10M4 14h16M7 18h10'/%3E%3C/svg%3E")}.bxi-outdent{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 6h16M11 10h9M11 14h9M4 18h16M8 9l-3 3 3 3'/%3E%3C/svg%3E")}.bxi-indent{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 6h16M11 10h9M11 14h9M4 18h16M5 9l3 3-3 3'/%3E%3C/svg%3E")}.bxi-table{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M3 4h18v16H3z'/%3E%3Cpath d='M3 10h18M3 15h18M9 4v16'/%3E%3C/svg%3E")}.bxi-emoji{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z'/%3E%3Cpath d='M8.5 14.5a4.5 4.5 0 0 0 7 0M9 9.5h.5M14.5 9.5h.5'/%3E%3C/svg%3E")}.bxi-clear-format{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M5 5h12M11 5 7 19'/%3E%3Cpath d='M14 14l6 6M20 14l-6 6'/%3E%3C/svg%3E")}.bxi-mark{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 6l5 3v6l-5 3-5-3V9z'/%3E%3C/svg%3E")}.bxi-globe{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z'/%3E%3Cpath d='M3 12h18M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9S9.5 5.5 12 3z'/%3E%3C/svg%3E")}.bxi-bell{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M6 16V11a6 6 0 0 1 12 0v5l2 2H4z'/%3E%3Cpath d='M10 21h4'/%3E%3C/svg%3E")}.bxi-variable{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M8 4c-2 0-3 1-3 3v2.5L3.5 12 5 14.5V17c0 2 1 3 3 3M16 4c2 0 3 1 3 3v2.5l1.5 2.5-1.5 2.5V17c0 2-1 3-3 3'/%3E%3Cpath d='M9.5 9l5 6M14.5 9l-5 6'/%3E%3C/svg%3E")}.bxi-siren{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M6 19v-6a6 6 0 0 1 12 0v6'/%3E%3Cpath d='M4 19h16v2H4zM12 3v2M4.2 6.2l1.4 1.4M19.8 6.2l-1.4 1.4'/%3E%3Cpath d='M12 11v4'/%3E%3C/svg%3E")}.bxi-menu{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M4 6h16M4 12h16M4 18h16'/%3E%3C/svg%3E")}.bxi-shield{--bxi:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.75' stroke-linecap='square' stroke-linejoin='miter'%3E%3Cpath d='M12 2.5 20 6v6c0 4.5-3.4 8.2-8 9.5-4.6-1.3-8-5-8-9.5V6z'/%3E%3Cpath d='M8.5 12l2.5 2.5 4.5-5'/%3E%3C/svg%3E")}/* basyrix-icons:end */
html,body{min-height:100%;background:var(--bg);color:var(--text);font-family:var(--font-sans);font-size:13px}
body{padding:0}.shell{max-width:1180px;margin:0 auto;padding:32px 24px 48px}.top{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;margin-bottom:24px}
.hdr{display:flex;align-items:center;gap:24px;height:56px;padding:0 24px;background:var(--bg);border-bottom:1px solid var(--border)}.logo{display:flex;align-items:center;gap:12px;text-decoration:none;flex-shrink:0}.logo img{width:24px;height:24px;object-fit:contain}.product-name{color:var(--text);font-size:13px;font-weight:600}
.hdr-nav{display:flex;align-items:center;gap:16px;margin-left:auto}.nav-link{font-size:12px;color:var(--muted);text-decoration:none;white-space:nowrap}.nav-link:hover{color:var(--text)}.hdr-nav .pill{padding:0 12px;height:32px;display:inline-flex;align-items:center}
.nav-label{font-size:11px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;padding:12px 4px 4px}.nav-label:first-child{padding-top:0}
.brand{color:var(--cyan);font-weight:800;letter-spacing:.08em;font-size:12px}.title{font-size:20px;font-weight:600}.sub{color:var(--muted);margin-top:6px;line-height:1.5;max-width:760px}
.top-actions{display:flex;gap:8px;align-items:center;flex-shrink:0}#logoutBtn:hover{border-color:var(--red);color:var(--red)}
.grid{display:grid;grid-template-columns:260px 1fr;gap:16px}.nav{display:flex;flex-direction:column;gap:4px}.nav button{border:1px solid transparent;background:transparent;color:var(--dim);border-radius:6px;height:32px;padding:0 8px;font:500 13px var(--font-sans);text-align:left;cursor:pointer}.nav button:hover{background:var(--surface);color:var(--text)}.pill{border:1px solid var(--border);background:transparent;color:var(--text);border-radius:6px;padding:8px 12px;font:600 12px var(--font-sans);cursor:pointer;text-decoration:none}.pill:hover{background:var(--surface2)}
.nav button.on{border-color:var(--border);color:var(--text);background:var(--surface2)}.panel{background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:14px}
h2{font-size:15px;margin-bottom:10px}.muted{color:var(--muted);line-height:1.5}.row{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:center;padding:10px 0;border-top:1px solid var(--border)}
.row:first-child{border-top:0}.badge{display:inline-flex;border:1px solid var(--border);border-radius:999px;padding:3px 8px;color:var(--dim);font-size:11px;margin:3px 6px 3px 0}.pending{color:var(--amber);border-color:#F59E0B55}.active{color:var(--green);border-color:#10B98155}.disabled{color:var(--red);border-color:#EF444455}
label{display:block;color:var(--muted);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;margin:12px 0 6px}textarea,input,select{width:100%;border:1px solid var(--border);background:var(--surface3);color:var(--text);border-radius:6px;padding:9px 10px;font:12px var(--font-mono)}
textarea{min-height:136px;resize:vertical}.btn{border:0;background:var(--cyan);color:#000;border-radius:6px;padding:9px 12px;font-weight:800;cursor:pointer}.btn.secondary{background:var(--surface3);color:var(--text);border:1px solid var(--border)}.btn.warn{background:var(--amber)}.btn.danger{background:var(--red);color:#fff}.danger-zone{margin-top:18px;padding:12px;border:1px solid #EF444455;border-radius:8px}.danger-zone h2{color:#FCA5A5}dialog{background:var(--surface2);color:var(--text);border:1px solid #EF444455;border-radius:8px;padding:18px;max-width:440px;width:calc(100% - 32px)}dialog::backdrop{background:#000a}.btn:disabled,textarea:disabled{opacity:.55;cursor:not-allowed}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.hidden{display:none}.msg{margin:12px 0;padding:10px 12px;border:1px solid #37C3EC44;background:#37C3EC10;color:var(--cyan);border-radius:6px}.error{border-color:#EF444455;background:#EF444410;color:#FCA5A5}.notice{border-color:#F59E0B55;background:#F59E0B12;color:#FCD34D}
.kv{display:grid;grid-template-columns:160px 1fr;gap:8px;padding:8px 0;border-top:1px solid var(--border)}.kv:first-child{border-top:0}.empty{padding:12px;color:var(--muted);border:1px dashed var(--border);border-radius:8px}
.model-row{display:grid;grid-template-columns:18px 1fr;gap:9px;align-items:start;padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--surface3);margin-bottom:6px;cursor:pointer}
.model-row:hover{border-color:var(--cyan)}.model-row input{width:auto;margin-top:2px}
.model-row b{display:block;font-size:12.5px}
.model-id{display:block;font-family:var(--font-mono);font-size:10.5px;color:var(--cyan);margin:2px 0 3px;word-break:break-all}
.model-note{display:block;color:var(--muted);font-size:11px;line-height:1.45}
@media(max-width:1100px){.hdr-nav .nav-link{display:none}}
@media(max-width:760px){.shell{padding:16px 16px 48px}.hdr{padding:0 16px;gap:12px}.product-name{display:none}.nav{flex-direction:row;overflow-x:auto}.nav-label{display:none}.nav button{flex-shrink:0;height:44px}.grid{grid-template-columns:1fr}.top{flex-direction:column}.row{grid-template-columns:1fr}.kv{grid-template-columns:1fr}}
</style></head><body><header class="hdr"><a class="logo" href="/" aria-label="Back to the app"><img src="/basyrix-logo.png" alt="Basyrix" width="24" height="24"><span class="product-name">${connectionSetup ? "Connections" : "Settings"}</span></a><nav class="hdr-nav" aria-label="Basyrix apps"><a class="nav-link" href="https://secops.basyrix.com/">SecOps</a><a class="nav-link" href="https://auto.basyrix.com/">Hyper-Automation</a><a class="nav-link" href="https://deceng.basyrix.com/">Decision Engine</a><a class="nav-link" href="https://council.basyrix.com/">Council</a><a class="nav-link" href="https://atlas.basyrix.com/">Atlas</a><a class="pill" href="/">Back to app</a><button class="pill" type="button" id="logoutBtn">Log out</button></nav></header><div class="shell">

<div class="top"><div><h1 class="title">${connectionSetup ? "Connection setup" : "Settings"}</h1>${connectionSetup ? '<p class="sub"><a class="pill" href="https://secops.basyrix.com/connectors">All connections</a></p>' : ""}</div></div>
<div id="msg" class="msg hidden"></div><div class="grid"><nav class="nav" aria-label="Settings sections">
${connectionSetup ? `<button type="button" data-tab="environments">Decision Engine</button>
<button type="button" data-tab="customers">Customer profile</button>
<button type="button" data-tab="automation">Hyper-Automation</button>
<button type="button" data-tab="council">Council and Chat</button>` : `<div class="nav-label">Account</div><button type="button" data-tab="profile" class="on">Profile</button><button type="button" data-tab="mail" id="navMail" hidden>Mail</button><button type="button" data-tab="mfa">Multi-factor auth</button><button type="button" data-tab="admin-links" id="navAdminLinks" hidden>Admin links</button><div class="nav-label">Organisation</div><button type="button" data-tab="approvals">Users</button><button type="button" data-tab="tenants">Workspaces</button>${connectorSettings ? '<button type="button" data-tab="connection-settings">Connections</button>' : ""}<a class="pill" href="/connections/setup">Connection setup</a>
`}</nav><main>
<section id="profile" class="panel"><h2>Profile</h2><div id="profileBody" class="muted">Loading profile...</div></section>
<section id="mail" class="panel hidden">
<h2>Mail</h2>
<p class="muted">Basyrix Mail is a separate surface, reached from here rather than from the app navigation. It is off by default for every account and granted per person, if you can see this section, your account has been approved for it.</p>
<div class="actions"><a class="pill" href="https://mail.basyrix.com/">Open Mail</a><a class="pill" id="mailAdminLink" href="https://mail.basyrix.com/mail-admin" hidden>Mail administration</a></div>
<div id="mailAdminNote" class="kv" hidden><div>Administration</div><div class="muted">Create mailboxes on the domain and approve which accounts may use Mail. Platform admins only.</div></div>
</section>
<section id="admin-links" class="panel hidden"><h2>Admin links</h2><p class="muted">Tools available to platform admins only.</p><div class="actions" id="adminLinkList"></div></section>
<section id="mfa" class="panel hidden">
<h2>Multi-factor authentication</h2>
<p class="muted">Adds a 6-digit authenticator-app code to password sign-in.</p>
<div id="mfaStatus" class="muted">Loading...</div>
<div id="mfaEnableActions" class="actions hidden"><button class="btn" type="button" id="mfaEnableBtn">Enable MFA</button></div>
<div id="mfaEnrollStep" class="hidden">
<p class="muted">Scan this with Google Authenticator, Authy, 1Password, or any TOTP app -- or enter the secret key manually if you can't scan.</p>
<div id="mfaQrWrap" class="hidden"><div id="mfaQrCode" style="display:inline-block;padding:12px;background:#FFFFFF;border-radius:8px;line-height:0"></div></div>
<p id="mfaQrNote" class="muted hidden">A QR code couldn't be generated for this account -- add it to your authenticator app using the secret key below.</p>
<div class="kv"><div class="muted">Secret key</div><div id="mfaSecretValue" style="font-family:var(--font-mono);word-break:break-all"></div></div>
<label for="mfaConfirmCode">6-digit code from your app</label>
<input id="mfaConfirmCode" type="text" inputmode="numeric" placeholder="123456" maxlength="6" autocomplete="one-time-code">
<div class="actions"><button class="btn" type="button" id="mfaConfirmBtn">Confirm and enable</button><button class="btn secondary" type="button" id="mfaEnrollCancelBtn">Cancel</button></div>
</div>
<div id="mfaRecoveryStep" class="hidden">
<p class="muted"><strong>Save these recovery codes now.</strong> Each one works once, only if you lose access to your authenticator app. They will not be shown again.</p>
<div id="mfaRecoveryCodes" style="font-family:var(--font-mono);white-space:pre-line;overflow-wrap:anywhere;padding:10px;background:var(--surface3);border:1px solid var(--border);border-radius:6px"></div>
<div class="actions"><button class="btn" type="button" id="mfaRecoveryDoneBtn">I've saved these codes</button></div>
</div>
<div id="mfaReplaceToggle" class="actions hidden"><button class="btn secondary" type="button" id="mfaShowReplaceBtn">Replace recovery codes</button></div>
<div id="mfaReplaceStep" class="hidden">
<p class="muted">Replaces your saved recovery codes and signs out other sessions. Your authenticator stays enabled.</p>
<label for="mfaReplacePassword">Current password</label><input id="mfaReplacePassword" type="password" autocomplete="current-password">
<label for="mfaReplaceCode">6-digit code from your authenticator</label><input id="mfaReplaceCode" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code">
<div class="actions"><button class="btn" type="button" id="mfaReplaceBtn">Replace codes</button><button class="btn secondary" type="button" id="mfaReplaceCancelBtn">Cancel</button></div>
</div>
<div id="mfaDisableToggle" class="actions hidden"><button class="btn warn" type="button" id="mfaShowDisableBtn">Disable MFA</button></div>
<div id="mfaDisableStep" class="hidden">
<label for="mfaDisablePassword">Current password, to confirm it's you</label>
<input id="mfaDisablePassword" type="password" autocomplete="current-password">
<div class="actions"><button class="btn warn" type="button" id="mfaDisableBtn">Disable MFA</button><button class="btn secondary" type="button" id="mfaDisableCancelBtn">Cancel</button></div>
</div>
</section>
<section id="approvals" class="panel hidden"><h2>User management</h2><p class="muted" id="approvalScope">All new accounts stay pending until an admin activates them. Set someone's role to change what they can reach.</p><div id="addUser" class="hidden" style="margin:12px 0 16px;padding-bottom:12px;border-bottom:1px solid var(--border)"><h2>Invite a user</h2><p class="muted">Emails them a one-time link to choose their own password. Their account is approved with the role you pick, but nothing can sign into it until they follow the link -- no password ever passes through you.</p><label for="newUserEmail">Email</label><input id="newUserEmail" type="email" autocomplete="off"><label for="newUserRole">Role</label><select id="newUserRole"></select><div id="newUserTenantWrap" class="hidden"><label for="newUserTenant">Workspace</label><select id="newUserTenant"></select></div><div class="actions"><button class="btn" type="button" id="createUserBtn">Send invite</button></div><div id="inviteLinkBox" class="hidden"><p class="msg notice">The invite email could not be sent. Give this one-time link to <b id="inviteLinkEmail"></b> yourself, over a channel you trust -- anyone holding it can set this account's password. It expires in <span id="inviteLinkTtl"></span> hours.</p><div class="actions" style="margin-top:0"><input id="inviteLinkValue" type="text" readonly><button class="btn secondary" type="button" id="inviteLinkCopy">Copy link</button><button class="btn secondary" type="button" id="inviteLinkDismiss">Done</button></div></div></div><div id="approvalList" class="empty">Loading users...</div></section>
<section id="tenants" class="panel hidden"><h2>Workspaces</h2><p class="muted">Every tenant on the platform, with how many accounts belong to it. An empty workspace can be removed in one click. Deleting one that still has users removes every account, credential and setting in it, and needs your password and its exact name.</p><div id="tenantList" class="empty">Loading workspaces...</div></section>
<section id="customers" class="panel hidden"><h2>Customer profile</h2><p class="muted">Tenant/customer-level metadata shared by all app surfaces.</p><label for="customerJson">Customer profile JSON</label><textarea id="customerJson"></textarea><div class="actions"><button class="btn" type="button" data-save="customer_profile">Save customer profile</button></div></section>
<section id="environments" class="panel hidden"><h2>Decision Engine environments</h2><p class="muted">Store environment names, URLs, tenant IDs, and deployment labels in one place.</p><label for="environmentsJson">Environments JSON</label><textarea id="environmentsJson"></textarea><div class="actions"><button class="btn" type="button" data-save="environments">Save environments</button></div></section>
${connectorSettings ? `<section id="connection-settings" class="panel hidden">
<h2>Advanced connection settings</h2>
<p class="muted">Disable collection or Azure access, rotate credentials, or delete a connection. Setup, testing and collection history are in <a class="pill" href="/connectors">Connections</a>.</p>
<div id="connector-admin" aria-live="polite"></div>
</section>` : ""}
<section id="automation" class="panel hidden"><h2>Automation tools</h2><p class="muted">Store your workspace Torq credential separately from automation configuration.</p><label for="keyTorq">Torq credential</label><input id="keyTorq" type="password" autocomplete="new-password">
<div class="actions"><button class="btn" type="button" id="saveTorqKey">Save Torq credential</button><button class="btn secondary" type="button" id="clearTorqKey">Remove Torq credential</button></div>
<label for="automationJson">Automation tools JSON</label><textarea id="automationJson"></textarea><div class="actions"><button class="btn" type="button" data-save="automation_tools">Save automation tools</button></div></section>
<section id="council" class="panel hidden"><h2>Council and Chat models</h2>
<p class="muted">The models that make up your Council. This is the single place they're chosen: the Council designer and Council reviews in SecOps use the panel set here. Ask Bashir uses Cloudflare Workers AI. An analyst can send a proposed action through the policy gate.</p>
<label>Built-in Cloudflare models</label>
<p class="muted">No API key needed, these run on Workers AI. Pick at least two: a council of differing models disagrees usefully, while copies of one model mostly agree with themselves and inflate the consensus score without adding scrutiny.</p>
<div id="cfModelList"></div>
<label for="chairmanModel">Chairman <span style="text-transform:none;font-weight:400">: synthesizes the final answer from the members' responses</span></label>
<select id="chairmanModel"></select>
<div class="actions"><button class="btn" type="button" id="saveCouncilModels">Save Council models</button><button class="btn secondary" type="button" id="resetCouncilModels">Reset to defaults</button><button class="btn secondary" type="button" id="allCouncilModels">Use every hosted model</button></div>
<p class="muted">The default panel includes GLM 5.3 and a DeepSeek V4.1 Flash chairman, which require Workers Paid or available gateway credits. Every model on the list sits on the Council with "Use every hosted model". Each one answers every chat turn and every deliberation stage, so turns take as long as the slowest model and cost scales with the count. In chat, a model that times out is answered by gpt-oss 20B in its seat.</p>
<h2 style="margin-top:22px">Bring your own key</h2>
<p class="muted">Optional. Re-enter any keys previously saved in this browser to bind them to the current workspace. Keys are encrypted on the server for your account and workspace, and are never shown again; they let you add models from these providers instead of, or alongside, the built-in ones. Leave blank to use the built-in Cloudflare models, configured server keys, or deterministic mock mode.</p>
<label for="keyAnthropic">Anthropic API key</label><input id="keyAnthropic" type="password" placeholder="sk-ant-..." autocomplete="off"><label for="keyOpenai">OpenAI API key</label><input id="keyOpenai" type="password" placeholder="sk-..." autocomplete="off"><label for="keyOpenrouter">OpenRouter API key</label><input id="keyOpenrouter" type="password" placeholder="sk-or-..." autocomplete="off"><div class="actions"><button class="btn" type="button" id="saveProviderKeys">Save provider keys</button><button class="btn secondary" type="button" id="clearProviderKeys">Remove provider keys</button></div>
<label for="councilJson">Advanced: raw Council config JSON</label>
<p class="muted">The stored object, including any BYOK members the checkboxes above can't express. Editing here overwrites what's set above.</p>
<textarea id="councilJson"></textarea><div class="actions"><button class="btn" type="button" data-save="council">Save raw JSON</button></div></section>
<dialog id="dangerDialog" aria-labelledby="dangerTitle"><h2 id="dangerTitle"></h2><p class="muted" id="dangerBody"></p><div id="dangerNameWrap" class="hidden"><label for="dangerName">Type <b id="dangerNameValue"></b> to confirm</label><input id="dangerName" type="text" autocomplete="off"></div><label for="dangerPassword">Your password</label><input id="dangerPassword" type="password" autocomplete="current-password"><p id="dangerError" class="msg error hidden" role="alert" aria-live="assertive"></p><div class="actions"><button class="btn danger" type="button" id="dangerConfirm"></button><button class="btn secondary" type="button" id="dangerCancel">Cancel</button></div></dialog>
</main></div></div>
<script>
(function(){
  // isAdmin is the *platform* operator (cross-tenant). canManageUsers also covers tenant_admin,
  // who manages people inside their own workspace only -- the API enforces that scoping; these
  // flags just decide what's worth rendering.
  var connectionSetup = ${connectionSetup};
  var setupSections = ["environments", "customers", "automation", "council"];
  var state = { profile: null, settings: {}, isAdmin: false, hasMail: false, canManageUsers: false, canManageSettings: false, mfaEnabled: false, mfaRequired: false, mfaStep: "idle", users: [], tenants: [] };
  var MANAGED_ROLES = ["shield_atlas", "atlas_pro", "enterprise_customer", "customer", "demo", "atlas", "soc", "mail", "operate", "operate_approver", "code", "code_approver", "tenant_admin", "admin"];

  /**
   * Built-in Cloudflare Workers AI models a council can be composed from.
   *
   * Built-in means no key: they run on the Workers AI binding council-api already has, so a
   * deliberation costs Cloudflare Neurons rather than needing an Anthropic/OpenAI key pasted into
   * this page. Model ids are taken from Cloudflare's own model catalogue -- do not invent one, a
   * wrong id fails at inference time with nothing useful in the UI.
   *
   * The note is the reason you'd pick it, and it matters more here than raw benchmark quality: a
   * council member has to return strict JSON at four separate stages, and a model that answers in
   * prose instead gets its response discarded as malformed. Do not treat a retired model as available.
   * Keep this selector synchronized with services/council-api/src/models.ts.
   */
  var CF_MODELS = [
    { id: "@cf/deepseek-ai/deepseek-v4.1-flash-1214", label: "DeepSeek V4.1 Flash", note: "1M context, efficient frontier reasoning (Workers Paid or gateway credits).", paid: true },
    { id: "@cf/zai-org/glm-5.3", label: "GLM 5.3", note: "Z.ai flagship for code and long agentic tasks (Workers Paid).", paid: true },
    { id: "@cf/zai-org/glm-4.7-flash", label: "GLM 4.7 Flash", note: "131k context, inexpensive optional model." },
    { id: "@cf/openai/gpt-oss-120b", label: "gpt-oss 120B", note: "OpenAI open weights, general purpose with adjustable reasoning." },
    { id: "@cf/openai/gpt-oss-20b", label: "gpt-oss 20B", note: "Smaller gpt-oss with low reasoning effort for fast chat fallback." },
    { id: "@cf/qwen/qwen3.8-27b", label: "Qwen 3.8 27B", note: "262k context, vision, reasoning and function calling." },
    { id: "@cf/google/gemma-4-26b-a4b-it", label: "Gemma 4 26B", note: "256k context, thinking mode, function calling." },
    { id: "@cf/meta/llama-4-scout-17b-16e-instruct", label: "Llama 4 Scout 17B", note: "Multimodal MoE, good breadth for long evidence." },
    { id: "@cf/meta/llama-3.3-70b-instruct-fp8-fast", label: "Llama 3.3 70B", note: "Strong general-purpose answers at speed." },
    { id: "@cf/mistralai/mistral-small-3.1-24b-instruct", label: "Mistral Small 3.1 24B", note: "128k context, vision, function calling." },
    { id: "@cf/ibm-granite/granite-4.0-h-micro", label: "Granite 4.0 Micro", note: "IBM, very cheap, good at instruction following." },
    { id: "@cf/aisingapore/gemma-sea-lion-v4-27b-it", label: "SEA-LION v4 27B", note: "Tuned for Southeast Asian languages." },
  ];

  /** A council of differing models disagrees usefully; three copies of one model mostly agree with
   * themselves, which inflates consensus_score without adding scrutiny. */
  var DEFAULT_COUNCIL_MODELS = [
    "@cf/zai-org/glm-5.3",
    "@cf/openai/gpt-oss-120b",
    "@cf/mistralai/mistral-small-3.1-24b-instruct",
    "@cf/qwen/qwen3.8-27b",
    "@cf/meta/llama-4-scout-17b-16e-instruct",
  ];
  var DEFAULT_CHAIRMAN_MODEL = "@cf/deepseek-ai/deepseek-v4.1-flash-1214";
  var MIN_COUNCIL_MEMBERS = 2;
  var map = { customer_profile: "customerJson", environments: "environmentsJson", automation_tools: "automationJson", council: "councilJson" };
  var msg = document.getElementById("msg");

  function show(message, kind) {
    msg.textContent = message;
    msg.className = "msg " + (kind || "");
  }
  function hideMessage() {
    msg.className = "msg hidden";
    msg.textContent = "";
  }
  function pretty(value) {
    return JSON.stringify(value || {}, null, 2);
  }
  function parseTextarea(id) {
    try {
      return JSON.parse(document.getElementById(id).value || "{}");
    } catch (error) {
      throw new Error("Invalid JSON in " + id + ": " + error.message);
    }
  }
  function el(tag, attrs, textValue) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function(key) {
      if (key === "class") node.className = attrs[key];
      else if (key === "dataset") Object.keys(attrs[key]).forEach(function(name) { node.dataset[name] = attrs[key][name]; });
      else node.setAttribute(key, attrs[key]);
    });
    if (textValue !== undefined) node.textContent = textValue;
    return node;
  }
  async function api(path, options) {
    var init = Object.assign({ credentials: "include" }, options || {});
    init.headers = Object.assign({}, init.headers || {});
    if (init.body && !init.headers["Content-Type"]) init.headers["Content-Type"] = "application/json";
    var response = await fetch("/auth" + path, init);
    var text = await response.text();
    var body = {};
    if (text) {
      try { body = JSON.parse(text); } catch (_) { body = { detail: text }; }
    }
    if (!response.ok) throw new Error(body.detail || ("Request failed: " + response.status));
    return body;
  }
  function setTab(name, updateHash) {
    if (connectionSetup !== setupSections.includes(name)) return;
    hideMessage();
    document.querySelectorAll(".nav button").forEach(function(button) { button.classList.toggle("on", button.dataset.tab === name); });
    document.querySelectorAll("main section").forEach(function(section) { section.classList.toggle("hidden", section.id !== name); });
    if (updateHash !== false) history.replaceState(null, "", "#" + name);
    if (name === "connection-settings") loadConnectorSettings();
  }
  async function connectorRequest(path, options) {
    var response = await fetch("/hub/v1" + path, Object.assign({
      credentials: "include",
      headers: { "Content-Type": "application/json" },
    }, options));
    var data = await response.json().catch(function() { return {}; });
    if (!response.ok) throw new Error(data.detail || "Connection request failed (" + response.status + ").");
    return data;
  }

  async function loadConnectorSettings() {
    var list = document.getElementById("connector-admin");
    if (!list) return;
    list.textContent = "Loading connections…";
    try {
      var data = await connectorRequest("/connections");
      list.textContent = "";
      if (!data.connections.length) list.textContent = "No connections in this workspace.";
      for (var connection of data.connections) renderConnectorSettings(list, connection);
    } catch (error) {
      list.textContent = error.message;
    }
  }

  function renderConnectorSettings(list, connection) {
    var path = "/connections/" + encodeURIComponent(connection.id);
    var row = el("div", { class: "row" });
    row.append(el("span", null, connection.label + " · " + connection.status));
    var actions = el("div", { class: "actions" });
    function action(label, prompt, options, className, suffix) {
      var button = el("button", { class: className, type: "button" }, label);
      button.onclick = async function() {
        if (prompt && !confirm(prompt)) return;
        for (var item of actions.querySelectorAll("button")) item.disabled = true;
        try {
          await connectorRequest(path + suffix, options);
          await loadConnectorSettings();
          show(label === "Delete" ? "Connection deleted." : "Connection disabled.");
        } catch (error) {
          show(error.message, "error");
          for (var item of actions.querySelectorAll("button")) item.disabled = false;
        }
      };
      actions.append(button);
    }
    if (connection.status === "enabled" || connection.status === "ready") {
      action("Disable", "", {
        method: "POST",
        body: JSON.stringify({ enabled: false, revision: connection.revision }),
      }, "btn warn", "/enabled");
    }
    if (connection.provider !== "webhook") {
      actions.append(el("a", { class: "pill", href: "/connectors?rotate=" + encodeURIComponent(connection.id) }, "Rotate credentials"));
    }
    action("Delete", "Delete " + connection.label + " and its credentials? Collected evidence follows the workspace retention policy.",
      { method: "DELETE" }, "btn danger", "");
    row.append(actions);
    list.append(row);
  }

  function renderProfile() {
    var target = document.getElementById("profileBody");
    target.textContent = "";
    var user = state.profile && state.profile.user;
    var tenant = state.profile && state.profile.tenant;
    if (!user) {
      target.appendChild(el("p", { class: "muted" }, "Profile unavailable. Sign in again and try once more."));
      return;
    }
    var rows = [
      ["Email", user.email],
      ["Workspace", tenant && tenant.name ? tenant.name : user.tenant_id],
      ["Status", user.status || "unknown"],
      ["Roles", (user.roles || []).join(", ") || "none"],
      ["Requested role", user.requested_role || "none"],
    ];
    rows.forEach(function(row) {
      var wrap = el("div", { class: "kv" });
      wrap.appendChild(el("div", { class: "muted" }, row[0]));
      wrap.appendChild(el("div", {}, row[1]));
      target.appendChild(wrap);
    });
    // Irreversible actions on your own account and workspace. A platform admin's workspace is the
    // one they operate the platform through, so it is never offered here (the API refuses it too).
    var zone = el("div", { class: "danger-zone" });
    zone.appendChild(el("h2", {}, "Danger zone"));
    // Passwordless historical accounts must complete ordinary password setup first.
    if (user.password_setup_required) {
      zone.appendChild(el("p", { class: "muted" }, "This account has no password configured. Deleting accounts or workspaces asks for your password, so set one first from the Reset tab on the sign-in page."));
      target.appendChild(zone);
      return;
    }
    var actions = el("div", { class: "actions" });
    if (state.canManageUsers && !state.isAdmin && tenant && tenant.id) {
      actions.appendChild(el("button", { class: "btn danger", type: "button", id: "deleteWorkspaceBtn" }, "Delete this workspace"));
    }
    actions.appendChild(el("button", { class: "btn danger", type: "button", id: "deleteAccountBtn" }, "Delete my account"));
    zone.appendChild(el("p", { class: "muted" }, "Deleting your account removes your sign-in, sessions, API keys and MFA. Deleting the workspace removes every account in it as well. Neither can be undone."));
    zone.appendChild(actions);
    target.appendChild(zone);
  }
  // Draws the module grid POST /auth/mfa/enroll returns as an inline SVG, built node by node --
  // the server sends a bitmap, not markup, so nothing here parses server-supplied HTML. Returns
  // false when there's no usable grid, which is the caller's cue to fall back to manual entry.
  //
  // The white background and the 4-module quiet zone around the grid are not decoration: this
  // page is dark-themed, and a QR printed light-on-dark or crowded to its edge is one many phone
  // cameras will not lock onto.
  function renderQrCode(container, qr) {
    container.textContent = "";
    if (!qr || !qr.size || !qr.rows || qr.rows.length !== qr.size) return false;
    var ns = "http://www.w3.org/2000/svg";
    var quiet = 4;
    var span = qr.size + quiet * 2;
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + span + " " + span);
    svg.setAttribute("width", "196");
    svg.setAttribute("height", "196");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "QR code for adding this account to an authenticator app");
    var background = document.createElementNS(ns, "rect");
    background.setAttribute("width", String(span));
    background.setAttribute("height", String(span));
    background.setAttribute("fill", "#FFFFFF");
    svg.appendChild(background);
    // One path for the whole symbol, with each horizontal run of dark modules as a single
    // subpath -- roughly 2,500 individual rects would otherwise land in the DOM.
    var d = "";
    for (var y = 0; y < qr.size; y++) {
      var row = qr.rows[y];
      for (var x = 0; x < qr.size; x++) {
        if (row.charAt(x) !== "1") continue;
        var run = 1;
        while (x + run < qr.size && row.charAt(x + run) === "1") run++;
        d += "M" + (x + quiet) + " " + (y + quiet) + "h" + run + "v1h-" + run + "z";
        x += run - 1;
      }
    }
    var path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    path.setAttribute("fill", "#000000");
    svg.appendChild(path);
    container.appendChild(svg);
    return true;
  }
  function renderMfa() {
    var status = document.getElementById("mfaStatus");
    var enableActions = document.getElementById("mfaEnableActions");
    var enrollStep = document.getElementById("mfaEnrollStep");
    var recoveryStep = document.getElementById("mfaRecoveryStep");
    var disableToggle = document.getElementById("mfaDisableToggle");
    var disableStep = document.getElementById("mfaDisableStep");
    var replaceToggle = document.getElementById("mfaReplaceToggle");
    var replaceStep = document.getElementById("mfaReplaceStep");
    [enableActions, enrollStep, recoveryStep, disableToggle, disableStep, replaceToggle, replaceStep].forEach(function(el) { el.classList.add("hidden"); });

    if (state.mfaStep === "enrolling") {
      status.textContent = "Finish setting up your authenticator app.";
      enrollStep.classList.remove("hidden");
    } else if (state.mfaStep === "recovery") {
      status.textContent = "MFA is now on for your account.";
      recoveryStep.classList.remove("hidden");
    } else if (state.mfaStep === "replacing") {
      status.textContent = "Confirm your password and authenticator code.";
      replaceStep.classList.remove("hidden");
    } else if (state.mfaStep === "disabling") {
      status.textContent = "MFA is on for your account.";
      disableStep.classList.remove("hidden");
    } else if (state.mfaEnabled && state.mfaRequired) {
      // The API refuses to disable it (POST /mfa/disable answers 409), so don't offer the button.
      status.textContent = "MFA is on, and required for your account.";
      replaceToggle.classList.remove("hidden");
    } else if (state.mfaEnabled) {
      status.textContent = "MFA is on for your account.";
      disableToggle.classList.remove("hidden");
      replaceToggle.classList.remove("hidden");
    } else {
      status.textContent = "MFA is off -- password alone signs you in.";
      enableActions.classList.remove("hidden");
    }
  }

  function renderSettings() {
    Object.keys(map).forEach(function(key) {
      var textarea = document.getElementById(map[key]);
      textarea.value = pretty(state.settings[key]);
      textarea.disabled = !state.canManageSettings;
    });
    document.querySelectorAll("[data-save]").forEach(function(button) {
      button.disabled = !state.canManageSettings;
      button.title = state.canManageSettings ? "" : "Admin or customer access required";
    });
    renderCouncilModels();
    if (!state.canManageSettings) show("Settings are visible only to active admin/customer accounts. New accounts do not receive a session cookie until approval.", "notice");
  }

  /** The model ids currently configured as council members, built-in or not. */
  function configuredCouncilMembers() {
    var council = state.settings.council || {};
    return Array.isArray(council.members) ? council.members : [];
  }

  function renderCouncilModels() {
    var list = document.getElementById("cfModelList");
    var chairmanSelect = document.getElementById("chairmanModel");
    if (!list || !chairmanSelect) return;

    var members = configuredCouncilMembers();
    var selected = {};
    members.forEach(function(m) { if (m && m.model) selected[m.model] = true; });
    // Nothing configured yet: show the defaults ticked, so saving without touching anything
    // records exactly what the Council would have used anyway rather than an empty council.
    if (members.length === 0) DEFAULT_COUNCIL_MODELS.forEach(function(id) { selected[id] = true; });

    list.textContent = "";
    CF_MODELS.forEach(function(model) {
      var row = el("label", { class: "model-row" });
      var box = el("input", { type: "checkbox", value: model.id });
      box.checked = Boolean(selected[model.id]);
      box.disabled = !state.canManageSettings;
      row.appendChild(box);
      var text = el("span", {});
      text.appendChild(el("b", {}, model.label));
      text.appendChild(el("span", { class: "model-id" }, model.id));
      text.appendChild(el("span", { class: "model-note" }, model.note));
      row.appendChild(text);
      list.appendChild(row);
    });

    // Saved older or custom Workers AI choices outside the current catalogue need explicit review.
    // Do not silently move a seat to another model: the provider and spend could change.
    var unavailable = members.filter(function(m) { return m && m.provider === "workers_ai" && !CF_MODELS.some(function(model) { return model.id === m.model; }); });
    if (unavailable.length) {
      list.appendChild(el("p", { class: "muted", role: "alert" }, "Saved models not in the current hosted list: " + unavailable.map(function(m) { return m.model; }).join(", ") + ". Choose replacements (or explicitly reset to defaults). Saving the visible panel removes these old seats."));
    }

    // A BYOK member (an Anthropic or OpenAI model) has no checkbox to live in, so say it's there
    // rather than letting the panel imply the council is only what's ticked.
    var external = members.filter(function(m) { return m && m.provider && m.provider !== "workers_ai"; });
    if (external.length > 0) {
      list.appendChild(el("p", { class: "muted" }, external.length + " additional non-Cloudflare member(s) configured via the raw JSON below: "
        + external.map(function(m) { return m.provider + "/" + m.model; }).join(", ")));
    }

    var council = state.settings.council || {};
    var chairmanModel = (council.chairman && council.chairman.model) || DEFAULT_CHAIRMAN_MODEL;
    chairmanSelect.textContent = "";
    var chairmanUnavailable = (council.chairman && council.chairman.provider && council.chairman.provider !== "workers_ai") || !CF_MODELS.some(function(model) { return model.id === chairmanModel; });
    if (chairmanUnavailable) {
      var unavailableOption = el("option", { value: "", disabled: "" }, "Saved chairman: " + chairmanModel + " (choose replacement)");
      unavailableOption.selected = true;
      chairmanSelect.appendChild(unavailableOption);
    }
    CF_MODELS.forEach(function(model) {
      var option = el("option", { value: model.id }, model.label);
      if (!chairmanUnavailable && model.id === chairmanModel) option.selected = true;
      chairmanSelect.appendChild(option);
    });
    chairmanSelect.disabled = !state.canManageSettings;
    document.getElementById("saveCouncilModels").disabled = !state.canManageSettings;
    document.getElementById("resetCouncilModels").disabled = !state.canManageSettings;
    document.getElementById("allCouncilModels").disabled = !state.canManageSettings;
  }

  function checkedCouncilModels() {
    return [].slice.call(document.querySelectorAll("#cfModelList input[type=checkbox]"))
      .filter(function(box) { return box.checked; })
      .map(function(box) { return box.value; });
  }

  async function saveCouncilModels(models, chairmanModel) {
    if (!CF_MODELS.some(function(model) { return model.id === chairmanModel; })) {
      show("Choose a current hosted chairman model, or reset to defaults. The previous chairman was not changed.", "error");
      return;
    }
    if (models.length < MIN_COUNCIL_MEMBERS) {
      show("Pick at least " + MIN_COUNCIL_MEMBERS + " models, a council needs more than one voice to rank and verify.", "error");
      return;
    }
    // Non-Cloudflare members are preserved: they're configured through the raw JSON and the
    // checkboxes have no way to represent them, so rebuilding from ticks alone would delete them.
    var keptExternal = configuredCouncilMembers().filter(function(m) { return m && m.provider && m.provider !== "workers_ai"; });
    var next = Object.assign({}, state.settings.council || {}, {
      members: models.map(function(model, i) { return { id: "member-" + (i + 1), provider: "workers_ai", model: model }; }).concat(keptExternal),
      chairman: { id: "chairman", provider: "workers_ai", model: chairmanModel },
    });
    var button = document.getElementById("saveCouncilModels");
    button.disabled = true;
    try {
      var settings = Object.assign({}, state.settings);
      settings.council = next;
      var saved = await api("/settings", { method: "PATCH", body: JSON.stringify({ settings: settings }) });
      state.settings = saved.settings || {};
      renderSettings();
      show("Council models saved. The Council designer and SecOps enrichment both use these.");
    } catch (error) {
      show(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }
  var providerInputs = { anthropic: "keyAnthropic", openai: "keyOpenai", openrouter: "keyOpenrouter", torq: "keyTorq" };

  async function loadProviderKeys() {
    try {
      var data = await api("/setup-credentials");
      for (var provider of Object.keys(providerInputs)) {
        document.getElementById(providerInputs[provider]).placeholder =
          data.configured.includes(provider) ? "Saved · enter a new value to replace" : "Enter credential";
      }
    } catch (error) {
      if (connectionSetup) show(error.message, "error");
    }
  }

  async function changeProviderKeys(providers, remove) {
    try {
      for (var provider of providers) {
        var input = document.getElementById(providerInputs[provider]);
        var value = input.value.trim();
        if (!remove && !value) continue;
        await api("/setup-credentials/" + provider, remove
          ? { method: "DELETE" }
          : { method: "PUT", body: JSON.stringify({ value: value }) });
        input.value = "";
        if (provider !== "torq") localStorage.removeItem("basyrix_key_" + provider);
      }
      await loadProviderKeys();
      show(remove ? "Credentials removed." : "Credentials saved securely.");
    } catch (error) {
      show(error.message, "error");
    }
  }

  function needsPasswordSetup() {
    return !!(state.profile && state.profile.user && state.profile.user.password_setup_required);
  }
  function renderApprovals(users) {
    var list = document.getElementById("approvalList");
    list.textContent = "";
    list.className = "";
    if (!state.canManageUsers) {
      list.className = "empty";
      list.textContent = "Admin only. Use an admin or workspace-admin account to manage users.";
      return;
    }
    if (!Array.isArray(users) || users.length === 0) {
      list.className = "empty";
      list.textContent = "No users found.";
      return;
    }
    // Pending accounts first -- they're the ones waiting on somebody -- then everyone else, so
    // this is a full management view rather than only an approvals queue.
    var visible = users.filter(function(user) { return user.status === "pending"; })
      .concat(users.filter(function(user) { return user.status !== "pending"; }));
    visible.forEach(function(user) {
      var row = el("div", { class: "row" });
      var left = el("div");
      left.appendChild(el("b", {}, user.email));
      left.appendChild(el("br"));
      left.appendChild(el("span", { class: "badge " + (user.status || "") }, user.status || "unknown"));
      left.appendChild(el("span", { class: "badge" }, "requested: " + (user.requested_role || (user.roles || []).join(", ") || "none")));
      if (user.invite_pending) left.appendChild(el("span", { class: "badge pending" }, "invite not yet accepted"));
      else if (user.mfa_required && !user.mfa_enabled && user.status === "active") left.appendChild(el("span", { class: "badge pending" }, "MFA not set up yet"));
      if (user.mfa_enabled) left.appendChild(el("span", { class: "badge active" }, "MFA on"));
      // Your own row gets no action buttons. "Demo" and "Disable" here are a one-way door -- this
      // whole panel is admin-only, so an admin who demotes or disables themselves locks themselves
      // out of the very screen that could undo it. The API refuses it too (PATCH /users/:id), but
      // the button should never have been sitting there inviting the click in the first place.
      var isSelf = state.profile && state.profile.user && state.profile.user.id === user.id;
      var actions = el("div", { class: "actions" });
      if (isSelf) {
        actions.appendChild(el("span", { class: "badge active" }, "this is you"));
      } else {
        if (user.status === "pending") {
          actions.appendChild(el("button", { class: "btn", type: "button", dataset: { action: "approve", id: user.id } }, "Approve"));
        }
        if (user.invite_pending && user.status === "active") {
          actions.appendChild(el("button", { class: "btn secondary", type: "button", dataset: { action: "resend-invite", id: user.id } }, "Resend invite"));
        }
        // Only a platform admin may grant or remove platform admin, so that option simply isn't
        // offered to a workspace admin. The API refuses it either way (assertManageable); this
        // just avoids presenting a choice that would always fail.
        var select = el("select", { dataset: { role: user.id }, "aria-label": "Role for " + user.email });
        MANAGED_ROLES.forEach(function(role) {
          if (role === "admin" && !state.isAdmin) return;
          var option = el("option", { value: role }, role);
          if ((user.roles || []).indexOf(role) !== -1) option.selected = true;
          select.appendChild(option);
        });
        actions.appendChild(select);
        actions.appendChild(el("button", { class: "btn secondary", type: "button", dataset: { action: "role", id: user.id } }, "Set role"));
        if (user.status === "disabled") {
          actions.appendChild(el("button", { class: "btn", type: "button", dataset: { action: "approve", id: user.id } }, "Re-enable"));
        } else {
          actions.appendChild(el("button", { class: "btn warn", type: "button", dataset: { action: "disable", id: user.id } }, "Disable"));
        }
        if (!needsPasswordSetup()) actions.appendChild(el("button", { class: "btn danger", type: "button", dataset: { action: "delete-user", id: user.id, email: user.email } }, "Delete"));
      }
      row.appendChild(left);
      row.appendChild(actions);
      list.appendChild(row);
    });
  }
  function renderTenants(tenants) {
    var list = document.getElementById("tenantList");
    list.textContent = "";
    list.className = "";
    if (!state.isAdmin) {
      list.className = "empty";
      list.textContent = "Platform admins only. Workspaces are managed by Basyrix, not per-tenant.";
      return;
    }
    if (!Array.isArray(tenants) || tenants.length === 0) {
      list.className = "empty";
      list.textContent = "No workspaces found.";
      return;
    }
    tenants.forEach(function(tenant) {
      var row = el("div", { class: "row" });
      var left = el("div");
      left.appendChild(el("b", {}, tenant.name));
      left.appendChild(el("br"));
      left.appendChild(el("span", { class: "badge " + (tenant.user_count === 0 ? "pending" : "active") }, tenant.user_count === 1 ? "1 user" : tenant.user_count + " users"));
      left.appendChild(el("span", { class: "badge" }, tenant.id));
      var actions = el("div", { class: "actions" });
      actions.appendChild(el("input", { type: "text", value: tenant.name, dataset: { name: tenant.id }, "aria-label": "Name for " + tenant.name }));
      actions.appendChild(el("button", { class: "btn secondary", type: "button", dataset: { action: "rename-tenant", id: tenant.id } }, "Rename"));
      var ownTenant = state.profile && state.profile.user && state.profile.user.tenant_id;
      if (tenant.user_count === 0) {
        actions.appendChild(el("button", { class: "btn warn", type: "button", dataset: { action: "delete-tenant", id: tenant.id } }, "Delete"));
      } else if (tenant.id !== ownTenant && !needsPasswordSetup()) {
        // The workspace you sign in through is never offered: the API refuses it.
        actions.appendChild(el("button", { class: "btn danger", type: "button", dataset: { action: "purge-tenant", id: tenant.id, name: tenant.name } }, "Delete workspace"));
      }
      row.appendChild(left);
      row.appendChild(actions);
      list.appendChild(row);
    });
  }
  // Only shown to managers; the platform-admin role and the workspace picker only to platform
  // admins, since the API refuses both to a workspace admin (POST /users).
  function renderAddUser() {
    document.getElementById("addUser").classList.toggle("hidden", !state.canManageUsers);
    if (!state.canManageUsers) return;
    var roleSelect = document.getElementById("newUserRole");
    roleSelect.textContent = "";
    MANAGED_ROLES.forEach(function(role) {
      if (role === "admin" && !state.isAdmin) return;
      var option = el("option", { value: role }, role);
      if (role === "demo") option.selected = true;
      roleSelect.appendChild(option);
    });
    var tenantWrap = document.getElementById("newUserTenantWrap");
    var tenantSelect = document.getElementById("newUserTenant");
    var ownTenant = state.profile && state.profile.user && state.profile.user.tenant_id;
    tenantWrap.classList.toggle("hidden", !(state.isAdmin && state.tenants.length > 0));
    tenantSelect.textContent = "";
    state.tenants.forEach(function(tenant) {
      var option = el("option", { value: tenant.id }, tenant.name);
      if (tenant.id === ownTenant) option.selected = true;
      tenantSelect.appendChild(option);
    });
  }
  // Only reached when the invite email couldn't be delivered. The link is a bearer credential for
  // the account, so it is shown once, in this page only, and dropped as soon as it is dismissed.
  function showInviteResult(email, res) {
    var box = document.getElementById("inviteLinkBox");
    if (res.invite_sent || !res.invite_url) {
      box.classList.add("hidden");
      document.getElementById("inviteLinkValue").value = "";
      show("Invite emailed to " + email + ".");
      return;
    }
    hideMessage();
    document.getElementById("inviteLinkEmail").textContent = email;
    document.getElementById("inviteLinkTtl").textContent = String(Math.round((res.invite_expires_in_seconds || 0) / 3600));
    document.getElementById("inviteLinkValue").value = res.invite_url;
    box.classList.remove("hidden");
  }
  async function createUser(button) {
    hideMessage();
    var email = document.getElementById("newUserEmail");
    var body = { email: email.value.trim(), role: document.getElementById("newUserRole").value };
    if (state.isAdmin && state.tenants.length > 0) body.tenant_id = document.getElementById("newUserTenant").value;
    button.disabled = true;
    try {
      var res = await api("/users", { method: "POST", body: JSON.stringify(body) });
      email.value = "";
      showInviteResult(body.email, res);
      await loadUsers();
      if (state.isAdmin) await loadTenants();
    } catch (error) {
      show(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }
  async function resendInvite(id, button) {
    hideMessage();
    button.disabled = true;
    try {
      var res = await api("/users/" + encodeURIComponent(id) + "/invite", { method: "POST" });
      showInviteResult(res.user.email, res);
    } catch (error) {
      show(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }
  async function loadUsers() {
    try {
      state.users = await api("/users");
      renderApprovals(state.users);
    } catch (error) {
      // A 403 here is the authoritative answer, whatever the profile roles suggested.
      state.canManageUsers = false;
      renderApprovals(null);
    }
    renderAddUser();
  }
  async function loadTenants() {
    if (!state.isAdmin) {
      renderTenants(null);
      return;
    }
    try {
      state.tenants = await api("/tenants");
      renderTenants(state.tenants);
      renderAddUser();
    } catch (error) {
      state.isAdmin = false;
      renderTenants(null);
    }
  }
  async function patchTenant(id, body, button) {
    if (button) button.disabled = true;
    try {
      await api("/tenants/" + encodeURIComponent(id), { method: "PATCH", body: JSON.stringify(body) });
      show("Workspace updated.");
      await loadTenants();
    } catch (error) {
      show(error.message, "error");
    } finally {
      if (button) button.disabled = false;
    }
  }
  async function deleteTenant(id, button) {
    if (button) button.disabled = true;
    try {
      await api("/tenants/" + encodeURIComponent(id), { method: "DELETE" });
      show("Workspace deleted.");
      await loadTenants();
    } catch (error) {
      show(error.message, "error");
    } finally {
      if (button) button.disabled = false;
    }
  }
  // One confirmation dialog for every irreversible action on this page: it collects the password
  // the API re-checks and, for a workspace, its exact name. Resolves null when cancelled. The
  // password is cleared from the field as soon as it has been read.
  var dangerPending = null;
  function confirmDanger(opts) {
    var dialog = document.getElementById("dangerDialog");
    document.getElementById("dangerTitle").textContent = opts.title;
    document.getElementById("dangerBody").textContent = opts.body;
    document.getElementById("dangerConfirm").textContent = opts.action;
    document.getElementById("dangerNameWrap").classList.toggle("hidden", !opts.confirmName);
    document.getElementById("dangerNameValue").textContent = opts.confirmName || "";
    document.getElementById("dangerName").value = "";
    document.getElementById("dangerPassword").value = "";
    document.getElementById("dangerError").classList.add("hidden");
    return new Promise(function(resolve) {
      dangerPending = { resolve: resolve, confirmName: opts.confirmName || null };
      dialog.showModal();
      document.getElementById(opts.confirmName ? "dangerName" : "dangerPassword").focus();
    });
  }
  function settleDanger(value) {
    var pending = dangerPending;
    dangerPending = null;
    document.getElementById("dangerPassword").value = "";
    var dialog = document.getElementById("dangerDialog");
    if (dialog.open) dialog.close();
    if (pending) pending.resolve(value);
  }
  function dangerError(text) {
    var box = document.getElementById("dangerError");
    box.textContent = text;
    box.classList.remove("hidden");
  }
  document.getElementById("dangerConfirm").addEventListener("click", function() {
    if (!dangerPending) return;
    var name = document.getElementById("dangerName").value;
    var password = document.getElementById("dangerPassword").value;
    if (dangerPending.confirmName && name !== dangerPending.confirmName) return dangerError("The name doesn't match.");
    if (!password) return dangerError("Enter your password.");
    settleDanger({ password: password, confirm_name: name });
  });
  document.getElementById("dangerCancel").addEventListener("click", function() { settleDanger(null); });
  document.getElementById("dangerDialog").addEventListener("cancel", function(event) { event.preventDefault(); settleDanger(null); });

  function clearBrowserCredentials() {
    ["basyrix_key_anthropic", "basyrix_key_openai", "basyrix_key_openrouter"].forEach(function(key) { localStorage.removeItem(key); });
  }
  async function deleteUser(id, email, button) {
    hideMessage();
    var creds = await confirmDanger({ title: "Delete " + email + "?", body: "Their account, sessions, API keys and MFA are removed permanently. To keep the account but block access, use Disable instead.", action: "Delete user" });
    if (!creds) return;
    button.disabled = true;
    try {
      await api("/users/" + encodeURIComponent(id), { method: "DELETE", body: JSON.stringify({ password: creds.password }) });
      show(email + " was deleted.");
      await loadUsers();
      if (state.isAdmin) await loadTenants();
    } catch (error) {
      show(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }
  async function deleteWorkspace(id, name, button) {
    hideMessage();
    var own = state.profile && state.profile.user && state.profile.user.tenant_id === id;
    var creds = await confirmDanger({
      title: "Delete the " + name + " workspace?",
      body: "Every account in it, with their sessions, API keys and MFA, and the workspace's settings and stored integration keys are deleted permanently." + (own ? " This includes your own account; you will be signed out." : ""),
      action: "Delete workspace",
      confirmName: name,
    });
    if (!creds) return;
    if (button) button.disabled = true;
    try {
      var res = await api("/tenants/" + encodeURIComponent(id) + "/delete", { method: "POST", body: JSON.stringify(creds) });
      if (own) {
        clearBrowserCredentials();
        location.href = "/login.html";
        return;
      }
      show(name + " was deleted (" + res.user_count + (res.user_count === 1 ? " account)." : " accounts)."));
      await loadTenants();
      await loadUsers();
    } catch (error) {
      show(error.message, "error");
    } finally {
      if (button) button.disabled = false;
    }
  }
  async function deleteMyAccount(button) {
    hideMessage();
    var creds = await confirmDanger({ title: "Delete your account?", body: "Your sign-in, sessions, API keys and MFA are removed permanently. If you manage a workspace other people use, hand it to another admin first.", action: "Delete my account" });
    if (!creds) return;
    button.disabled = true;
    try {
      await api("/account/delete", { method: "POST", body: JSON.stringify({ password: creds.password }) });
      clearBrowserCredentials();
      location.href = "/login.html";
    } catch (error) {
      show(error.message, "error");
      button.disabled = false;
    }
  }
  document.getElementById("profileBody").addEventListener("click", function(event) {
    var button = event.target.closest("button");
    if (!button) return;
    var tenant = state.profile && state.profile.tenant;
    if (button.id === "deleteAccountBtn") deleteMyAccount(button);
    if (button.id === "deleteWorkspaceBtn" && tenant) deleteWorkspace(tenant.id, tenant.name, button);
  });

  async function patchUser(id, body, button) {
    if (button) button.disabled = true;
    try {
      await api("/users/" + encodeURIComponent(id), { method: "PATCH", body: JSON.stringify(body) });
      show("User updated.");
      await loadUsers();
    } catch (error) {
      show(error.message, "error");
    } finally {
      if (button) button.disabled = false;
    }
  }
  async function saveSettings(key, button) {
    if (button) button.disabled = true;
    try {
      var next = Object.assign({}, state.settings);
      next[key] = parseTextarea(map[key]);
      var saved = await api("/settings", { method: "PATCH", body: JSON.stringify({ settings: next }) });
      state.settings = saved.settings || {};
      renderSettings();
      show("Settings saved.");
    } catch (error) {
      show(error.message, "error");
    } finally {
      if (button) button.disabled = !state.canManageSettings;
    }
  }

  document.querySelector(".nav").addEventListener("click", function(event) {
    var button = event.target.closest("button[data-tab]");
    if (button) setTab(button.dataset.tab);
  });
  window.addEventListener("hashchange", function() {
    var name = location.hash.slice(1);
    if (document.getElementById(name)) setTab(name, false);
  });
  // Bound to both lists: the workspace buttons live in tenantList, and were never reachable when
  // this was registered on approvalList alone.
  function onListAction(event) {
    var button = event.target.closest("button[data-action]");
    if (!button) return;
    var action = button.dataset.action;
    var id = button.dataset.id;
    if (action === "approve") patchUser(id, { status: "active" }, button);
    if (action === "disable") patchUser(id, { status: "disabled" }, button);
    if (action === "resend-invite") resendInvite(id, button);
    if (action === "role") {
      var select = document.querySelector('[data-role="' + id + '"]');
      // Sent with status:"active" because a role is meaningless on a pending account -- the API
      // forces roles back to ["pending"] for any user left in that state.
      if (select) patchUser(id, { status: "active", role: select.value }, button);
    }
    if (action === "rename-tenant") {
      var input = document.querySelector('[data-name="' + id + '"]');
      if (input) patchTenant(id, { name: input.value }, button);
    }
    if (action === "delete-tenant") deleteTenant(id, button);
    if (action === "purge-tenant") deleteWorkspace(id, button.dataset.name, button);
    if (action === "delete-user") deleteUser(id, button.dataset.email, button);
  }
  document.getElementById("approvalList").addEventListener("click", onListAction);
  document.getElementById("tenantList").addEventListener("click", onListAction);
  // Registered once, here with the other page-level handlers -- never inside a render function,
  // which runs again on every settings save and would stack a duplicate listener each time.
  document.getElementById("createUserBtn").addEventListener("click", function(event) { createUser(event.currentTarget); });
  document.getElementById("inviteLinkCopy").addEventListener("click", async function() {
    var input = document.getElementById("inviteLinkValue");
    try { await navigator.clipboard.writeText(input.value); show("Invite link copied."); } catch (error) { input.select(); }
  });
  document.getElementById("inviteLinkDismiss").addEventListener("click", function() {
    document.getElementById("inviteLinkValue").value = "";
    document.getElementById("inviteLinkBox").classList.add("hidden");
  });
  document.querySelectorAll("[data-save]").forEach(function(button) {
    button.addEventListener("click", function() { saveSettings(button.dataset.save, button); });
  });
  document.getElementById("saveCouncilModels").addEventListener("click", function() {
    saveCouncilModels(checkedCouncilModels(), document.getElementById("chairmanModel").value);
  });
  document.getElementById("resetCouncilModels").addEventListener("click", function() {
    saveCouncilModels(DEFAULT_COUNCIL_MODELS.slice(), DEFAULT_CHAIRMAN_MODEL);
  });
  document.getElementById("allCouncilModels").addEventListener("click", function() {
    document.querySelectorAll("#cfModelList input[type=checkbox]").forEach(function(box) { box.checked = true; });
    saveCouncilModels(checkedCouncilModels(), document.getElementById("chairmanModel").value);
  });
  document.getElementById("saveTorqKey").addEventListener("click", function() { changeProviderKeys(["torq"], false); });
  document.getElementById("clearTorqKey").addEventListener("click", function() { changeProviderKeys(["torq"], true); });
  document.getElementById("saveProviderKeys").addEventListener("click", function() { changeProviderKeys(["anthropic", "openai", "openrouter"], false); });
  document.getElementById("clearProviderKeys").addEventListener("click", function() { changeProviderKeys(["anthropic", "openai", "openrouter"], true); });

  // The /auth/logout endpoint existed but nothing in any UI called it -- there was no way to sign
  // out short of clearing cookies by hand. Logging out server-side matters here rather than just
  // dropping the cookie: the session row is revoked, so a copied cookie stops working too.
  document.getElementById("logoutBtn").addEventListener("click", async function() {
    var btn = document.getElementById("logoutBtn");
    btn.disabled = true;
    try {
      await api("/logout", { method: "POST" });
    } catch (error) {
      // Even a failed call should land the user on the login page rather than stranding them on a
      // settings screen they may no longer be authorised for.
      show(error.message, "error");
    } finally {
      // Remove any browser key left by an older version when signing out.
      ["basyrix_key_anthropic", "basyrix_key_openai", "basyrix_key_openrouter"].forEach(function(key) { localStorage.removeItem(key); });
      location.href = "/login.html";
    }
  });

  document.getElementById("mfaEnableBtn").addEventListener("click", async function() {
    hideMessage();
    try {
      var res = await api("/mfa/enroll", { method: "POST" });
      document.getElementById("mfaSecretValue").textContent = res.secret;
      var scannable = renderQrCode(document.getElementById("mfaQrCode"), res.otpauth_qr);
      document.getElementById("mfaQrWrap").classList.toggle("hidden", !scannable);
      document.getElementById("mfaQrNote").classList.toggle("hidden", scannable);
      document.getElementById("mfaConfirmCode").value = "";
      state.mfaStep = "enrolling";
      renderMfa();
    } catch (error) {
      show(error.message, "error");
    }
  });
  document.getElementById("mfaEnrollCancelBtn").addEventListener("click", function() {
    state.mfaStep = "idle";
    renderMfa();
  });
  document.getElementById("mfaConfirmBtn").addEventListener("click", async function() {
    hideMessage();
    var btn = document.getElementById("mfaConfirmBtn");
    btn.disabled = true;
    try {
      var code = document.getElementById("mfaConfirmCode").value.trim();
      var res = await api("/mfa/confirm", { method: "POST", body: JSON.stringify({ code: code }) });
      state.mfaEnabled = true;
      // The doubled backslash below is required. This whole page is a JS template literal, so a
      // single backslash is consumed when the literal is evaluated and emits a REAL newline inside
      // the string -- an unterminated string literal, which is a syntax error that takes the entire
      // settings page script down with it: no profile, no MFA, no logout, nothing.
      document.getElementById("mfaRecoveryCodes").textContent = (res.recovery_codes || []).join("\\n");
      state.mfaStep = "recovery";
      renderMfa();
    } catch (error) {
      show(error.message, "error");
    } finally {
      btn.disabled = false;
    }
  });
  document.getElementById("mfaRecoveryDoneBtn").addEventListener("click", function() {
    state.mfaStep = "idle";
    renderMfa();
  });
  document.getElementById("mfaShowReplaceBtn").addEventListener("click", function() {
    document.getElementById("mfaReplacePassword").value = "";
    document.getElementById("mfaReplaceCode").value = "";
    state.mfaStep = "replacing";
    renderMfa();
  });
  document.getElementById("mfaReplaceCancelBtn").addEventListener("click", function() {
    document.getElementById("mfaReplacePassword").value = "";
    document.getElementById("mfaReplaceCode").value = "";
    state.mfaStep = "idle";
    renderMfa();
  });
  document.getElementById("mfaReplaceBtn").addEventListener("click", async function() {
    var btn = document.getElementById("mfaReplaceBtn");
    btn.disabled = true;
    hideMessage();
    try {
      var res = await api("/mfa/recovery-codes", { method: "POST", body: JSON.stringify({
        password: document.getElementById("mfaReplacePassword").value,
        code: document.getElementById("mfaReplaceCode").value.trim()
      }) });
      document.getElementById("mfaRecoveryCodes").textContent = (res.recovery_codes || []).join("\\n");
      state.mfaStep = "recovery";
      renderMfa();
    } catch (error) {
      show(error.message, "error");
    } finally {
      document.getElementById("mfaReplacePassword").value = "";
      document.getElementById("mfaReplaceCode").value = "";
      btn.disabled = false;
    }
  });
  document.getElementById("mfaShowDisableBtn").addEventListener("click", function() {
    document.getElementById("mfaDisablePassword").value = "";
    state.mfaStep = "disabling";
    renderMfa();
  });
  document.getElementById("mfaDisableCancelBtn").addEventListener("click", function() {
    state.mfaStep = "idle";
    renderMfa();
  });
  document.getElementById("mfaDisableBtn").addEventListener("click", async function() {
    hideMessage();
    var btn = document.getElementById("mfaDisableBtn");
    btn.disabled = true;
    try {
      var password = document.getElementById("mfaDisablePassword").value;
      await api("/mfa/disable", { method: "POST", body: JSON.stringify({ password: password }) });
      state.mfaEnabled = false;
      state.mfaStep = "idle";
      renderMfa();
      show("MFA disabled.");
    } catch (error) {
      show(error.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // The API returns these to platform admins only. The tab stays hidden when there are none.
  async function loadAdminLinks() {
    if (!state.isAdmin) return;
    try {
      var links = (await api("/admin-links")).links || [];
      var list = document.getElementById("adminLinkList");
      links.forEach(function(link) {
        list.appendChild(el("a", { class: "pill", href: link.url, rel: "noreferrer" }, link.label));
      });
      document.getElementById("navAdminLinks").hidden = links.length === 0;
    } catch (_) {
      // Optional extras: the rest of the page works without them.
    }
  }

  async function init() {
    try {
      state.profile = await api("/profile");
      var roles = (state.profile.user && state.profile.user.roles) || [];
      state.isAdmin = roles.indexOf("admin") !== -1;
      state.canManageUsers = state.isAdmin || roles.indexOf("tenant_admin") !== -1;
      state.canManageSettings = state.isAdmin || roles.indexOf("customer") !== -1 || roles.indexOf("enterprise_customer") !== -1 || roles.indexOf("tenant_admin") !== -1;
      // Mail is deliberately absent from every app's header nav: it is granted per person, so a
      // link in the shared header would send almost everyone to access-denied. The settings page
      // is where an account's own access is described, which makes it the honest place for it.
      // The admin role carries the mail surface in the permission matrix; the mail role is the
      // per-person grant. (No backticks in here -- this comment is inside a template literal.)
      state.hasMail = state.isAdmin || roles.indexOf("mail") !== -1;
      if (state.hasMail) {
        var navMail = document.getElementById("navMail");
        if (navMail) navMail.hidden = false;
        if (state.isAdmin) {
          document.getElementById("mailAdminLink").hidden = false;
          document.getElementById("mailAdminNote").hidden = false;
        }
      }
      // A workspace admin's list is their own tenant only, so say so rather than implying they're
      // looking at the whole platform.
      if (state.canManageUsers && !state.isAdmin) {
        document.getElementById("approvalScope").textContent = "The people in your workspace. New accounts stay pending until you activate them; set a role to change what someone can reach.";
      }
      state.mfaEnabled = !!(state.profile.user && state.profile.user.mfa_enabled);
      state.mfaRequired = !!(state.profile.user && state.profile.user.mfa_required);
      renderProfile();
      renderMfa();
    } catch (error) {
      show(error.message, "error");
      renderProfile();
      return;
    }
    // Open the requested section straight away; its data fills in as it arrives.
    var initialTab = location.hash.slice(1);
    if (!connectionSetup && setupSections.includes(initialTab)) {
      location.replace("/connections/setup#" + initialTab);
      return;
    }
    if (connectionSetup) setTab(setupSections.includes(initialTab) ? initialTab : "environments", false);
    else if (document.getElementById(initialTab)) setTab(initialTab, false);
    // Settings, users and workspaces don't depend on each other, so they load together rather than
    // one after another (three round trips became one).
    var settingsLoad = api("/settings").then(function (settings) {
      state.settings = settings.settings || {};
    }, function () {
      state.canManageSettings = false;
      state.settings = {};
    }).then(function () {
      renderSettings();
      if (connectionSetup) loadProviderKeys();
    });
    if (connectionSetup) await settingsLoad;
    else await Promise.all([settingsLoad, loadUsers(), loadTenants(), loadAdminLinks()]);
  }
  init();
})();
</script></body></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

function matchesApiRoute(pathname, route) {
  return matchesExact(pathname, route.exact) || matchesPrefix(pathname, route.prefixes) || matchesStartsWith(pathname, route.startsWith);
}

function presentsCredential(request) {
  return request.headers.has("authorization") || request.headers.has("x-api-key") || /session/i.test(request.headers.get("cookie") || "");
}

async function resolveIdentity(request, env) {
  if (!env.AUTH_API || typeof env.AUTH_API.fetch !== "function") {
    return { error: Response.json({ detail: "AUTH_API service binding is not configured" }, { status: 502 }) };
  }

  // Nobody signed in: auth-api would answer "guest" from these same headers, one trip to Frankfurt
  // later. Anything that looks like a credential, however malformed, still goes to auth-api.
  if (!presentsCredential(request)) {
    return { auth: { tenant_id: "guest", roles: ["guest"], subject: "guest", kind: "guest" } };
  }

  const url = new URL(request.url);
  url.pathname = "/auth/me";
  url.search = "";
  const response = await env.AUTH_API.fetch(new Request(url.toString(), { method: "GET", headers: request.headers }));

  // A rejected *credential* is not a server error: the cookie is stale, revoked, or was signed
  // with a secret that has since been rotated. Treating it as an error dumped raw JSON
  // ("could not resolve auth identity") in place of the app, and -- because the dead cookie was
  // still sitting in the browser -- every subsequent page did the same. Rotating
  // JWT_SIGNING_SECRET invalidated every live session at once and turned that into a total UI
  // outage. Resolve it to the signed-out identity instead and let the normal login flow take
  // over, flagging it so the caller can bin the cookie on the way past.
  if (response.status === 401 || response.status === 403) {
    return { auth: { tenant_id: "guest", roles: ["guest"], subject: "guest", kind: "guest" }, staleCredential: true };
  }
  if (!response.ok) {
    return { error: Response.json({ detail: "could not resolve auth identity" }, { status: response.status }) };
  }

  return { auth: await response.json() };
}

/** Expires the session cookie. Without this a stale cookie survives the redirect and the user
 * bounces off the login wall again on the very next request. Must mirror the Domain/Path the
 * cookie was set with (services/auth-api's setSessionCookie) or the browser keeps the old one. */
function clearStaleSessionCookie(response) {
  const headers = new Headers(response.headers);
  headers.append("Set-Cookie", "session=; Domain=.basyrix.com; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

// Roles that reach nothing beyond Basyrix Shield and Atlas: BASIC_ONLY_ROLES in
// services/shared/auth/permissions.ts (a test keeps the copies identical).
const BASIC_ONLY_ROLES = ["pending", "spyshield", "spyshield_pro", "shield_atlas", "atlas_pro", "soc", "guest"];
function hasSettingsPage(roles) {
  return Array.isArray(roles) && roles.some((role) => !BASIC_ONLY_ROLES.includes(role));
}

function accessDeniedRedirect(request, auth, surface) {
  const code = auth?.kind === "guest" ? "401" : "403";
  const current = new URL(request.url);
  const denied = new URL("/access-denied.html", current.origin);
  denied.searchParams.set("code", code);
  denied.searchParams.set("surface", surface);
  denied.searchParams.set("redirect", `${current.pathname}${current.search}`);
  return Response.redirect(denied.toString(), 302);
}

async function requirePageAccess(request, env, config) {
  if (!config.requiredSurface) return null;

  const { auth, error, staleCredential } = await resolveIdentity(request, env);
  if (error) return error;

  const roles = Array.isArray(auth?.roles) ? auth.roles : [];
  if (canAccess(roles, config.requiredSurface, "read")) return null;
  const denied = accessDeniedRedirect(request, auth, config.requiredSurface);
  return staleCredential ? clearStaleSessionCookie(denied) : denied;
}

/**
 * Path-level access, checked BEFORE a static asset is served. requiredSurface only guards the
 * entry page, so anything that exists as an asset (a page, a script, a JSON file) would otherwise
 * be served to anyone. A rule is { exact | prefixes | startsWith, surface, need, page, label }:
 * `page: true` redirects a browser to the access-denied page (401 for a guest, so it offers sign-in
 * and sign-up); otherwise the caller gets a JSON 401 or 403, which is what a script or fetch needs.
 */
/** Every spelling of a path an asset store might treat as the same file: as sent, percent-decoded,
 * with repeated slashes collapsed, and lower-cased. A guard that only matched the raw path could be
 * walked around with `//detections` or `/%64etections`; this errs on the side of guarding. */
function pathVariants(pathname) {
  const out = new Set([pathname]);
  let decoded = pathname;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    // keep the raw path: an undecodable path is only ever guarded more, never less
  }
  for (const p of [pathname, decoded]) {
    const collapsed = p.replace(/\/{2,}/g, "/");
    out.add(collapsed);
    out.add(collapsed.toLowerCase());
  }
  return [...out];
}

async function requireRouteAccess(request, env, rule) {
  const { auth, error, staleCredential } = await resolveIdentity(request, env);
  if (error) return error;
  const roles = Array.isArray(auth?.roles) ? auth.roles : [];
  const need = rule.need || "read";
  if (canAccess(roles, rule.surface, need)) return null;
  let denied;
  if (rule.page) {
    denied = accessDeniedRedirect(request, auth, rule.label || rule.surface);
  } else {
    const guest = auth?.kind === "guest";
    denied = Response.json(
      { detail: guest ? "sign in to use this" : "your account does not have access to this", surface: rule.surface, required: need },
      { status: guest ? 401 : 403, headers: { "cache-control": "no-store" } }
    );
  }
  return staleCredential ? clearStaleSessionCookie(denied) : denied;
}

export function createFrontendWorker(config) {
  const aliases = new Set(["/", config.page, ...(config.aliases || [])]);
  const redirects = config.redirects || {};
  // Extra pretty paths that serve a different page than config.page, query string intact
  // (e.g. spyshield.basyrix.com/fleet-map?demo). Each page enforces its own access via its API.
  const pages = config.pages || {};
  const apiRoutes = config.apiRoutes || [];
  const protectedRoutes = config.protectedRoutes || [];

  return {
    async fetch(request, env) {
      const url = new URL(request.url);
      const { pathname } = url;

      const connectionSetup = pathname === "/connections/setup" || pathname === "/connections/setup/";
      if (connectionSetup || pathname === "/settings" || pathname === "/settings.html" || pathname === "/profile" || pathname === "/profile.html") {
        const { auth, error, staleCredential } = await resolveIdentity(request, env);
        if (error) return error;
        if (auth?.kind !== "session") {
          const denied = accessDeniedRedirect(request, auth, "profile");
          return staleCredential ? clearStaleSessionCookie(denied) : denied;
        }
        // Shield-only and Atlas-only accounts (approved or still pending) have no settings page.
        if (!hasSettingsPage(auth.roles)) return accessDeniedRedirect(request, auth, "profile");
        return settingsPageResponse(config.connectorSettings && !connectionSetup, connectionSetup);
      }

      if (redirects[pathname]) return Response.redirect(redirects[pathname], 302);

      const variants = pathVariants(pathname);
      const guarded = protectedRoutes.find((rule) => variants.some((p) => matchesApiRoute(p, rule)));
      if (guarded) {
        const denied = await requireRouteAccess(request, env, guarded);
        if (denied) return denied;
      }

      for (const route of apiRoutes) {
        if (!matchesApiRoute(pathname, route)) continue;
        const service = env[route.binding];
        if (!service || typeof service.fetch !== "function") {
          return Response.json({ detail: `${route.binding} service binding is not configured` }, { status: 502 });
        }
        return service.fetch(request);
      }

      if (pages[pathname]) return servePage(request, env, pages[pathname]);

      if (aliases.has(pathname)) {
        const denied = await requirePageAccess(request, env, config);
        if (denied) return denied;
        return servePage(request, env, config.page);
      }

      const assetResponse = await fetchAsset(request, env);
      if (assetResponse.status !== 404) return request.method === "HEAD" ? new Response(null, assetResponse) : assetResponse;

      if (wantsHtml(request)) {
        const denied = await requirePageAccess(request, env, config);
        if (denied) return denied;
        return servePage(request, env, config.page);
      }

      return assetResponse;
    },
  };
}
