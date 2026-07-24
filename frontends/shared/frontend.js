function matchesPrefix(pathname, prefixes) {
  return prefixes.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`));
}

function cloneForPath(request, pathname) {
  const url = new URL(request.url);
  url.pathname = pathname;
  url.search = "";
  return new Request(url.toString(), request);
}

async function servePage(request, env, page) {
  return env.ASSETS.fetch(cloneForPath(request, page));
}

function wantsHtml(request) {
  const accept = request.headers.get("accept") || "";
  return accept.includes("text/html") || accept.includes("*/*");
}

export function createFrontendWorker(config) {
  const aliases = new Set(["/", config.page, ...(config.aliases || [])]);
  const apiRoutes = config.apiRoutes || [];

  return {
    async fetch(request, env) {
      const url = new URL(request.url);
      const { pathname } = url;

      for (const route of apiRoutes) {
        if (!matchesPrefix(pathname, route.prefixes)) continue;
        const service = env[route.binding];
        if (!service || typeof service.fetch !== "function") {
          return Response.json({ detail: `${route.binding} service binding is not configured` }, { status: 502 });
        }
        return service.fetch(request);
      }

      if (aliases.has(pathname)) return servePage(request, env, config.page);

      const assetResponse = await env.ASSETS.fetch(request);
      if (assetResponse.status !== 404) return assetResponse;

      if (wantsHtml(request)) return servePage(request, env, config.page);
      return assetResponse;
    },
  };
}
