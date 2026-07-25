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

async function servePage(request, env, page, surface) {
  const response = await env.ASSETS.fetch(cloneForPath(request, page));
  const withHeaders = new Response(response.body, response);
  if (surface) withHeaders.headers.set("x-basyrix-surface", surface);
  return withHeaders;
}

function wantsHtml(request) {
  const accept = request.headers.get("accept") || "";
  return accept.includes("text/html") || accept.includes("*/*");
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
        return servePage(request, env, config.page, config.requiredSurface);
      }

      const assetResponse = await env.ASSETS.fetch(request);
      if (assetResponse.status !== 404) return assetResponse;

      if (wantsHtml(request)) {
        const denied = await requirePageAccess(request, env, config);
        if (denied) return denied;
        return servePage(request, env, config.page, config.requiredSurface);
      }

      return assetResponse;
    },
  };
}
