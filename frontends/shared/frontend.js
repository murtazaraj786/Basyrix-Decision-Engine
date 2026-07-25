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

function cloneForPath(request, pathname) {
  const url = new URL(request.url);
  url.pathname = pathname;
  url.search = "";
  return new Request(url.toString(), request);
}

function canonicalAssetPath(page) {
  if (page === "/index.html") return "/";
  if (page.endsWith(".html")) return page.slice(0, -".html".length);
  return page;
}

async function decorateHtmlResponse(response) {
  const contentType = response.headers.get("content-type") || "";
  if (!contentType.includes("text/html")) return response;

  const wheel = [
    '<style id="basyrix-profile-wheel-css">',
    '.basyrix-profile-wheel{position:fixed;right:18px;bottom:18px;z-index:2147483647;width:42px;height:42px;border-radius:999px;',
    'display:flex;align-items:center;justify-content:center;background:#00D9FF;color:#000;text-decoration:none;font:700 20px/1 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;',
    'box-shadow:0 10px 30px rgba(0,217,255,.28);border:1px solid rgba(255,255,255,.22)}',
    '.basyrix-profile-wheel:hover{background:#00B8D9}',
    '@media(max-width:640px){.basyrix-profile-wheel{right:12px;bottom:12px;width:38px;height:38px}}',
    '</style>',
    '<a class="basyrix-profile-wheel" href="/settings" title="Profile and settings" aria-label="Profile and settings">&#9881;</a>',
  ].join("");

  const html = await response.text();
  const decorated = html.includes("</body>") ? html.replace("</body>", wheel + "</body>") : html + wheel;
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  return new Response(decorated, { status: response.status, statusText: response.statusText, headers });
}

async function servePage(request, env, page) {
  return decorateHtmlResponse(await env.ASSETS.fetch(cloneForPath(request, canonicalAssetPath(page))));
}

function wantsHtml(request) {
  const accept = request.headers.get("accept") || "";
  return accept.includes("text/html") || accept.includes("*/*");
}

function settingsPageResponse() {
  const html = [
    '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
    '<title>Basyrix - Profile Settings</title>',
    '<style>',
    '*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}',
    ':root{--bg:#0A0C10;--surface:#0F1117;--surface2:#161B26;--surface3:#1E2433;--border:#1E2D40;--cyan:#00D9FF;--green:#10B981;--amber:#F59E0B;--red:#EF4444;--text:#E2E8F0;--muted:#64748B;--dim:#94A3B8}',
    'html,body{min-height:100%;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:13px}',
    'body{padding:28px}.shell{max-width:1180px;margin:0 auto}.top{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;margin-bottom:22px}',
    '.brand{color:var(--cyan);font-weight:800;letter-spacing:.08em;font-size:12px}.title{font-size:24px;font-weight:800;margin-top:8px}.sub{color:var(--muted);margin-top:6px;line-height:1.5}',
    '.grid{display:grid;grid-template-columns:260px 1fr;gap:16px}.nav{display:flex;flex-direction:column;gap:6px}.nav button,.pill{border:1px solid var(--border);background:var(--surface2);color:var(--text);border-radius:8px;padding:10px 12px;font:600 12px inherit;text-align:left;cursor:pointer}',
    '.nav button.on{border-color:var(--cyan);color:var(--cyan);background:#00D9FF10}.panel{background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:14px}',
    'h2{font-size:15px;margin-bottom:10px}.muted{color:var(--muted);line-height:1.5}.row{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:center;padding:10px 0;border-top:1px solid var(--border)}',
    '.row:first-of-type{border-top:0}.badge{display:inline-flex;border:1px solid var(--border);border-radius:999px;padding:3px 8px;color:var(--dim);font-size:11px;margin-right:6px}.pending{color:var(--amber);border-color:#F59E0B55}.active{color:var(--green);border-color:#10B98155}',
    'label{display:block;color:var(--muted);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;margin:12px 0 6px}textarea,input,select{width:100%;border:1px solid var(--border);background:var(--surface3);color:var(--text);border-radius:6px;padding:9px 10px;font:12px ui-monospace,SFMono-Regular,Menlo,monospace}',
    'textarea{min-height:120px;resize:vertical}.btn{border:0;background:var(--cyan);color:#000;border-radius:6px;padding:9px 12px;font-weight:800;cursor:pointer}.btn.secondary{background:var(--surface3);color:var(--text);border:1px solid var(--border)}.btn.warn{background:var(--amber)}',
    '.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.hidden{display:none}.msg{margin:12px 0;padding:10px 12px;border:1px solid #00D9FF44;background:#00D9FF10;color:var(--cyan);border-radius:6px}.error{border-color:#EF444455;background:#EF444410;color:#FCA5A5}',
    '@media(max-width:760px){body{padding:16px}.grid{grid-template-columns:1fr}.top{flex-direction:column}}',
    '</style></head><body><div class="shell">',
    '<div class="top"><div><div class="brand">BASYRIX</div><div class="title">Profile Settings</div><div class="sub">One settings wheel for every app: account approvals, customer profiles, environments, Torq and automation tools, and Council BYOK model keys.</div></div><a class="pill" href="/">Back to app</a></div>',
    '<div id="msg" class="msg hidden"></div><div class="grid"><nav class="nav">',
    '<button data-tab="profile" class="on">Profile</button><button data-tab="approvals">Approvals</button><button data-tab="customers">Customers</button><button data-tab="environments">Environments</button><button data-tab="automation">Automation tools</button><button data-tab="council">Council BYOK models</button>',
    '</nav><main>',
    '<section id="profile" class="panel"><h2>Profile</h2><div id="profileBody" class="muted">Loading profile...</div></section>',
    '<section id="approvals" class="panel hidden"><h2>Account approvals</h2><p class="muted">All new accounts stay pending until an admin activates them.</p><div id="approvalList"></div></section>',
    '<section id="customers" class="panel hidden"><h2>Customer profile</h2><p class="muted">Tenant/customer-level metadata shared by all app surfaces.</p><label>Customer profile JSON</label><textarea id="customerJson"></textarea><div class="actions"><button class="btn" data-save="customer_profile">Save customer profile</button></div></section>',
    '<section id="environments" class="panel hidden"><h2>Environments</h2><p class="muted">Store environment names, URLs, tenant IDs, and deployment labels in one place.</p><label>Environments JSON</label><textarea id="environmentsJson"></textarea><div class="actions"><button class="btn" data-save="environments">Save environments</button></div></section>',
    '<section id="automation" class="panel hidden"><h2>Automation tools</h2><p class="muted">Torq and other automation integration config belongs here, not inside individual apps.</p><label>Automation tools JSON</label><textarea id="automationJson"></textarea><div class="actions"><button class="btn" data-save="automation_tools">Save automation tools</button></div></section>',
    '<section id="council" class="panel hidden"><h2>Council BYOK models</h2><p class="muted">Register external model providers and BYOK metadata for Council. Secrets should be rotated and stored carefully.</p><label>Council/model config JSON</label><textarea id="councilJson"></textarea><div class="actions"><button class="btn" data-save="council">Save Council settings</button></div></section>',
    '</main></div></div>',
    '<script>',
    'var state={me:null,profile:null,settings:{}};var map={customer_profile:"customerJson",environments:"environmentsJson",automation_tools:"automationJson",council:"councilJson"};',
    'function show(m,e){var el=document.getElementById("msg");el.textContent=m;el.className="msg"+(e?" error":"");}',
    'function pretty(v){return JSON.stringify(v||{},null,2)}',
    'function parse(id){try{return JSON.parse(document.getElementById(id).value||"{}")}catch(e){throw new Error("Invalid JSON in "+id)}}',
    'async function api(path,opt){var r=await fetch("/auth"+path,Object.assign({credentials:"include",headers:{"Content-Type":"application/json"}},opt||{}));var b=await r.json().catch(function(){return{}});if(!r.ok)throw new Error(b.detail||("Request failed: "+r.status));return b}',
    'function tab(name){document.querySelectorAll(".nav button").forEach(function(b){b.classList.toggle("on",b.dataset.tab===name)});document.querySelectorAll("main section").forEach(function(s){s.classList.toggle("hidden",s.id!==name)})}',
    'document.querySelectorAll(".nav button").forEach(function(b){b.onclick=function(){tab(b.dataset.tab)}});',
    'function renderProfile(){var p=state.profile;document.getElementById("profileBody").innerHTML="<div class=row><div><b>"+p.user.email+"</b><br><span class=muted>"+p.tenant.name+"</span></div><div><span class=badge>"+p.user.status+"</span><span class=badge>"+p.user.roles.join(", ")+"</span></div></div>"}',
    'function renderSettings(){Object.keys(map).forEach(function(k){document.getElementById(map[k]).value=pretty(state.settings[k])})}',
    'function renderApprovals(users){var list=document.getElementById("approvalList");if(!users){list.innerHTML="<p class=muted>Admin only.</p>";return}var pending=users.filter(function(u){return u.status==="pending"});list.innerHTML=(pending.length?pending:users.slice(0,20)).map(function(u){var role=u.requested_role||u.roles.join(", ");return "<div class=row><div><b>"+u.email+"</b><br><span class=badge "+u.status+">"+u.status+"</span><span class=badge>requested: "+role+"</span></div><div class=actions><button class=btn data-approve="+u.id+">Approve</button><button class=\"btn secondary\" data-demo="+u.id+">Demo</button><button class=\"btn warn\" data-disable="+u.id+">Disable</button></div></div>"}).join("")||"<p class=muted>No users found.</p>";',
    'list.querySelectorAll("[data-approve]").forEach(function(b){b.onclick=function(){patchUser(b.dataset.approve,{status:"active"})}});list.querySelectorAll("[data-demo]").forEach(function(b){b.onclick=function(){patchUser(b.dataset.demo,{status:"active",role:"demo"})}});list.querySelectorAll("[data-disable]").forEach(function(b){b.onclick=function(){patchUser(b.dataset.disable,{status:"disabled"})}})}',
    'async function patchUser(id,body){await api("/users/"+id,{method:"PATCH",body:JSON.stringify(body)});show("User updated");loadUsers()}',
    'document.querySelectorAll("[data-save]").forEach(function(b){b.onclick=async function(){try{var key=b.dataset.save;var next=Object.assign({},state.settings);next[key]=parse(map[key]);var saved=await api("/settings",{method:"PATCH",body:JSON.stringify({settings:next})});state.settings=saved.settings;renderSettings();show("Settings saved")}catch(e){show(e.message,true)}}});',
    'async function loadUsers(){try{renderApprovals(await api("/users"))}catch(e){renderApprovals(null)}}',
    'async function init(){try{state.me=await api("/me");state.profile=await api("/profile");state.settings=(await api("/settings")).settings||{};renderProfile();renderSettings();loadUsers()}catch(e){show(e.message,true)}}init();',
    '</script></body></html>',
  ].join("");
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}

function matchesApiRoute(pathname, route) {
  return matchesExact(pathname, route.exact) || matchesPrefix(pathname, route.prefixes) || matchesStartsWith(pathname, route.startsWith);
}

async function resolveIdentity(request, env) {
  if (!env.AUTH_API || typeof env.AUTH_API.fetch !== "function") {
    return { error: Response.json({ detail: "AUTH_API service binding is not configured" }, { status: 502 }) };
  }

  const url = new URL(request.url);
  url.pathname = "/auth/me";
  url.search = "";
  const response = await env.AUTH_API.fetch(new Request(url.toString(), request));
  if (!response.ok) {
    return { error: Response.json({ detail: "could not resolve auth identity" }, { status: response.status }) };
  }

  return { auth: await response.json() };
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

  const { auth, error } = await resolveIdentity(request, env);
  if (error) return error;

  const roles = Array.isArray(auth?.roles) ? auth.roles : [];
  if (canAccess(roles, config.requiredSurface, "read")) return null;
  return accessDeniedRedirect(request, auth, config.requiredSurface);
}

export function createFrontendWorker(config) {
  const aliases = new Set(["/", config.page, ...(config.aliases || [])]);
  const redirects = config.redirects || {};
  const apiRoutes = config.apiRoutes || [];

  return {
    async fetch(request, env) {
      const url = new URL(request.url);
      const { pathname } = url;

      if (pathname === "/settings" || pathname === "/settings.html" || pathname === "/profile" || pathname === "/profile.html") {
        const { auth, error } = await resolveIdentity(request, env);
        if (error) return error;
        if (auth?.kind !== "session") return accessDeniedRedirect(request, auth, "profile");
        return settingsPageResponse();
      }

      if (redirects[pathname]) return Response.redirect(redirects[pathname], 302);

      for (const route of apiRoutes) {
        if (!matchesApiRoute(pathname, route)) continue;
        const service = env[route.binding];
        if (!service || typeof service.fetch !== "function") {
          return Response.json({ detail: `${route.binding} service binding is not configured` }, { status: 502 });
        }
        return service.fetch(request);
      }

      if (aliases.has(pathname)) {
        const denied = await requirePageAccess(request, env, config);
        if (denied) return denied;
        return servePage(request, env, config.page);
      }

      const assetResponse = await env.ASSETS.fetch(request);
      if (assetResponse.status !== 404) return assetResponse;

      if (wantsHtml(request)) {
        const denied = await requirePageAccess(request, env, config);
        if (denied) return denied;
        return servePage(request, env, config.page);
      }

      return assetResponse;
    },
  };
}