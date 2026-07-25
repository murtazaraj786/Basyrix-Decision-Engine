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
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Basyrix - Profile Settings</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#0A0C10;--surface:#0F1117;--surface2:#161B26;--surface3:#1E2433;--border:#1E2D40;--cyan:#00D9FF;--green:#10B981;--amber:#F59E0B;--red:#EF4444;--text:#E2E8F0;--muted:#64748B;--dim:#94A3B8}
html,body{min-height:100%;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:13px}
body{padding:24px}.shell{max-width:1180px;margin:0 auto}.top{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;margin-bottom:20px}
.brand{color:var(--cyan);font-weight:800;letter-spacing:.08em;font-size:12px}.title{font-size:24px;font-weight:800;margin-top:8px}.sub{color:var(--muted);margin-top:6px;line-height:1.5}
.top-actions{display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end}.grid{display:grid;grid-template-columns:260px 1fr;gap:16px}.nav{display:flex;flex-direction:column;gap:6px}
.nav button,.pill{border:1px solid var(--border);background:var(--surface2);color:var(--text);border-radius:8px;padding:10px 12px;font:600 12px inherit;text-align:left;cursor:pointer;text-decoration:none}
.nav button.on{border-color:var(--cyan);color:var(--cyan);background:#00D9FF10}.panel{background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:14px}
h2{font-size:15px;margin-bottom:10px}.muted{color:var(--muted);line-height:1.5}.row{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:center;padding:10px 0;border-top:1px solid var(--border)}
.row:first-of-type{border-top:0}.badge{display:inline-flex;border:1px solid var(--border);border-radius:999px;padding:3px 8px;color:var(--dim);font-size:11px;margin:3px 4px 3px 0}.pending{color:var(--amber);border-color:#F59E0B55}.active{color:var(--green);border-color:#10B98155}.disabled{color:var(--red);border-color:#EF444455}
label{display:block;color:var(--muted);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;margin:12px 0 6px}textarea,input,select{width:100%;border:1px solid var(--border);background:var(--surface3);color:var(--text);border-radius:6px;padding:9px 10px;font:12px ui-monospace,SFMono-Regular,Menlo,monospace}
textarea{min-height:128px;resize:vertical}.btn{border:0;background:var(--cyan);color:#000;border-radius:6px;padding:9px 12px;font-weight:800;cursor:pointer}.btn.secondary{background:var(--surface3);color:var(--text);border:1px solid var(--border)}.btn.warn{background:var(--amber)}.btn:disabled{opacity:.48;cursor:not-allowed}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.hidden{display:none!important}.msg{margin:12px 0;padding:10px 12px;border:1px solid #00D9FF44;background:#00D9FF10;color:var(--cyan);border-radius:6px}.error{border-color:#EF444455;background:#EF444410;color:#FCA5A5}.ok{border-color:#10B98155;background:#10B98110;color:#86EFAC}
.kv{display:grid;grid-template-columns:150px 1fr;gap:6px;padding:5px 0}.section-state{padding:10px 12px;border:1px solid var(--border);border-radius:6px;background:var(--surface3);color:var(--muted);font-size:12px;margin:10px 0}
@media(max-width:760px){body{padding:14px}.grid{grid-template-columns:1fr}.top{flex-direction:column}.top-actions{justify-content:flex-start}.row{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="shell">
  <div class="top">
    <div>
      <div class="brand">BASYRIX</div>
      <div class="title">Profile Settings</div>
      <div class="sub">One settings wheel for every app: account approvals, customer profiles, environments, Torq and automation tools, and Council BYOK model keys.</div>
    </div>
    <div class="top-actions">
      <a class="pill" href="https://auto.basyrix.com/">Automation</a>
      <a class="pill" href="https://council.basyrix.com/">Council</a>
      <a class="pill" href="https://secops.basyrix.com/">SecOps</a>
      <a class="pill" href="https://deceng.basyrix.com/">Decision</a>
      <a class="pill" href="https://atlas.basyrix.com/">Atlas</a>
      <button class="pill" type="button" id="logoutBtn">Log out</button>
    </div>
  </div>
  <div id="msg" class="msg hidden"></div>
  <div class="grid">
    <nav class="nav">
      <button type="button" data-tab="profile" class="on">Profile</button>
      <button type="button" data-tab="approvals">Approvals</button>
      <button type="button" data-tab="customers">Customers</button>
      <button type="button" data-tab="environments">Environments</button>
      <button type="button" data-tab="automation">Automation tools</button>
      <button type="button" data-tab="providers">Provider keys</button>
      <button type="button" data-tab="council">Council BYOK models</button>
    </nav>
    <main>
      <section id="profile" class="panel"><h2>Profile</h2><div id="profileBody" class="section-state">Checking session...</div></section>
      <section id="approvals" class="panel hidden"><h2>Account approvals</h2><p class="muted">All new accounts stay pending until an admin activates them.</p><div id="approvalList" class="section-state">Loading users...</div></section>
      <section id="customers" class="panel hidden"><h2>Customer profile</h2><p class="muted">Tenant/customer-level metadata shared by all app surfaces.</p><label>Customer profile JSON</label><textarea id="customerJson">{}</textarea><div class="actions"><button class="btn" type="button" data-save="customer_profile">Save customer profile</button></div></section>
      <section id="environments" class="panel hidden"><h2>Environments</h2><p class="muted">Store environment names, URLs, tenant IDs, and deployment labels in one place.</p><label>Environments JSON</label><textarea id="environmentsJson">{}</textarea><div class="actions"><button class="btn" type="button" data-save="environments">Save environments</button></div></section>
      <section id="automation" class="panel hidden"><h2>Automation tools</h2><p class="muted">Torq and other automation integration config belongs here, not inside individual apps.</p><label>Automation tools JSON</label><textarea id="automationJson">{}</textarea><div class="actions"><button class="btn" type="button" data-save="automation_tools">Save automation tools</button></div></section>
      <section id="providers" class="panel hidden"><h2>Provider API keys</h2><p class="muted">Stored only in this browser on the current app hostname and sent with Council requests. Leave a field blank to fall back to this deployment's configured key, or to deterministic mock mode.</p><label>Anthropic API key</label><input id="keyAnthropic" type="password" placeholder="sk-ant-..." autocomplete="off"><label>OpenAI API key</label><input id="keyOpenai" type="password" placeholder="sk-..." autocomplete="off"><label>OpenRouter API key</label><input id="keyOpenrouter" type="password" placeholder="sk-or-..." autocomplete="off"><div class="actions"><button class="btn" type="button" id="providerKeysSave">Save provider keys</button><button class="btn secondary" type="button" id="providerKeysClear">Clear local keys</button></div><p class="muted" style="margin-top:10px">Tip: use this tab from <b>council.basyrix.com</b> so Council requests can read the same browser-local keys.</p></section>
      <section id="council" class="panel hidden"><h2>Council BYOK models</h2><p class="muted">Register external model providers and BYOK metadata for Council. Store real provider secrets in the managed secret store, not pasted notes.</p><label>Council/model config JSON</label><textarea id="councilJson">{}</textarea><div class="actions"><button class="btn" type="button" data-save="council">Save Council settings</button></div></section>
    </main>
  </div>
</div>
<script>
(function(){
  var state={me:null,profile:null,settings:{},users:null};
  var map={customer_profile:"customerJson",environments:"environmentsJson",automation_tools:"automationJson",council:"councilJson"};

  function byId(id){return document.getElementById(id)}
  function esc(v){
    var chars={"&":"&amp;","<":"&lt;",">":"&gt;"};
    chars[String.fromCharCode(34)]="&quot;";
    chars[String.fromCharCode(39)]="&#39;";
    return String(v==null?"":v).replace(/[&<>"']/g,function(c){return chars[c]});
  }
  function show(m,e){var el=byId("msg");el.textContent=m;el.className="msg "+(e?"error":"ok")}
  function clearMsg(){byId("msg").className="msg hidden"}
  function pretty(v){return JSON.stringify(v||{},null,2)}
  function parseJson(id){try{return JSON.parse(byId(id).value||"{}")}catch(e){throw new Error("Invalid JSON in "+id)}}
  async function api(path,opt){
    var r=await fetch("/auth"+path,Object.assign({credentials:"include",headers:{"Content-Type":"application/json","Accept":"application/json"}},opt||{}));
    var b=await r.json().catch(function(){return{}});
    if(!r.ok)throw new Error(b.detail||("Request failed: "+r.status));
    return b;
  }
  function tab(name){
    clearMsg();
    document.querySelectorAll(".nav button").forEach(function(b){b.classList.toggle("on",b.dataset.tab===name)});
    document.querySelectorAll("main section").forEach(function(s){s.classList.toggle("hidden",s.id!==name)});
  }
  document.querySelector(".nav").addEventListener("click",function(e){var b=e.target.closest("button[data-tab]");if(b)tab(b.dataset.tab)});

  function renderProfile(){
    var body=byId("profileBody");
    if(!state.me){body.className="section-state";body.textContent="No session found. Log in first, then come back here.";return}
    var p=state.profile;
    var roles=Array.isArray(state.me.roles)?state.me.roles:[];
    var html="";
    html+="<div class='kv'><b>Session</b><span><span class='badge active'>"+esc(state.me.kind)+"</span></span></div>";
    html+="<div class='kv'><b>Roles</b><span>"+roles.map(function(r){return "<span class='badge'>"+esc(r)+"</span>"}).join("")+"</span></div>";
    if(p&&p.user){
      html+="<div class='kv'><b>Email</b><span>"+esc(p.user.email)+"</span></div>";
      html+="<div class='kv'><b>Status</b><span><span class='badge "+esc(p.user.status)+"'>"+esc(p.user.status)+"</span></span></div>";
      html+="<div class='kv'><b>Tenant</b><span>"+esc((p.tenant&&p.tenant.name)||p.user.tenant_id)+"</span></div>";
    }
    html+="<p class='muted' style='margin-top:12px'>Session cookies are HttpOnly, so JavaScript cannot read the raw cookie value. This panel confirms whether the backend sees your session.</p>";
    body.className="";
    body.innerHTML=html;
  }
  function renderSettings(){
    Object.keys(map).forEach(function(k){byId(map[k]).value=pretty(state.settings[k])});
  }
  function setOrClearLocal(key,value){if(value)localStorage.setItem(key,value);else localStorage.removeItem(key)}
  function loadProviderKeys(){
    byId("keyAnthropic").value=localStorage.getItem("basyrix_key_anthropic")||"";
    byId("keyOpenai").value=localStorage.getItem("basyrix_key_openai")||"";
    byId("keyOpenrouter").value=localStorage.getItem("basyrix_key_openrouter")||"";
  }
  function saveProviderKeys(){
    setOrClearLocal("basyrix_key_anthropic",byId("keyAnthropic").value.trim());
    setOrClearLocal("basyrix_key_openai",byId("keyOpenai").value.trim());
    setOrClearLocal("basyrix_key_openrouter",byId("keyOpenrouter").value.trim());
    show("Provider keys saved in this browser for "+location.hostname);
  }
  function clearProviderKeys(){
    ["basyrix_key_anthropic","basyrix_key_openai","basyrix_key_openrouter"].forEach(function(k){localStorage.removeItem(k)});
    loadProviderKeys();
    show("Provider keys cleared from this browser");
  }
  function renderApprovals(users){
    var list=byId("approvalList");
    if(!users){list.className="section-state";list.textContent="Admin only, or user list could not be loaded.";return}
    list.className="";
    var rows=(users.filter(function(u){return u.status==="pending"}).concat(users.filter(function(u){return u.status!=="pending"}))).slice(0,40);
    if(!rows.length){list.innerHTML="<p class='muted'>No users found.</p>";return}
    list.innerHTML=rows.map(function(u){
      var role=u.requested_role||(Array.isArray(u.roles)?u.roles.join(", "):"demo");
      return "<div class='row'><div><b>"+esc(u.email)+"</b><br><span class='badge "+esc(u.status)+"'>"+esc(u.status)+"</span><span class='badge'>requested: "+esc(role)+"</span></div><div class='actions'><button class='btn' type='button' data-approve='"+esc(u.id)+"'>Approve</button><button class='btn secondary' type='button' data-demo='"+esc(u.id)+"'>Demo</button><button class='btn warn' type='button' data-disable='"+esc(u.id)+"'>Disable</button></div></div>";
    }).join("");
  }
  async function patchUser(id,body){
    await api("/users/"+encodeURIComponent(id),{method:"PATCH",body:JSON.stringify(body)});
    show("User updated");
    await loadUsers();
  }
  async function saveSetting(key){
    var next=Object.assign({},state.settings);
    next[key]=parseJson(map[key]);
    var saved=await api("/settings",{method:"PATCH",body:JSON.stringify({settings:next})});
    state.settings=saved.settings||{};
    renderSettings();
    show("Settings saved");
  }
  document.addEventListener("click",function(e){
    var approve=e.target.closest("[data-approve]");
    var demo=e.target.closest("[data-demo]");
    var disable=e.target.closest("[data-disable]");
    var save=e.target.closest("[data-save]");
    if(e.target.closest("#providerKeysSave")){saveProviderKeys();return}
    if(e.target.closest("#providerKeysClear")){clearProviderKeys();return}
    if(approve){patchUser(approve.dataset.approve,{status:"active"}).catch(function(err){show(err.message,true)});return}
    if(demo){patchUser(demo.dataset.demo,{status:"active",role:"demo"}).catch(function(err){show(err.message,true)});return}
    if(disable){patchUser(disable.dataset.disable,{status:"disabled"}).catch(function(err){show(err.message,true)});return}
    if(save){saveSetting(save.dataset.save).catch(function(err){show(err.message,true)});return}
  });
  byId("logoutBtn").addEventListener("click",async function(){
    try{await api("/logout",{method:"POST"});location.href="/login.html"}catch(e){show(e.message,true)}
  });

  async function loadSession(){
    try{state.me=await api("/me")}
    catch(e){state.me=null;show(e.message,true)}
    renderProfile();
  }
  async function loadProfile(){
    try{state.profile=await api("/profile")}
    catch(e){state.profile=null;show(e.message,true)}
    renderProfile();
  }
  async function loadSettings(){
    try{state.settings=(await api("/settings")).settings||{};renderSettings()}
    catch(e){
      state.settings={};renderSettings();
      document.querySelectorAll("[data-save]").forEach(function(b){b.disabled=true});
      show("Settings are admin/customer only: "+e.message,true);
    }
  }
  async function loadUsers(){
    try{state.users=await api("/users");renderApprovals(state.users)}
    catch(e){state.users=null;renderApprovals(null)}
  }
  async function init(){
    loadProviderKeys();
    if(location.hash==="#providers")tab("providers");
    await loadSession();
    if(!state.me||state.me.kind!=="session"){renderProfile();return}
    await Promise.all([loadProfile(),loadSettings(),loadUsers()]);
  }
  init();
})();
</script>
</body>
</html>`;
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