/**
 * Catch-all Pages Function — see app/functions/[[path]].ts for the full
 * rationale (explicit API-path allowlist, not context.next() status sniffing,
 * because Pages' SPA-style 404 fallback returns 200 + index.html for
 * unmatched paths). appv0/index.html already calls fetch("/runs") and
 * fetch("/compliance") directly; this is what makes those same-origin calls
 * actually resolve to the live engine.
 */
interface Env {
  SECOPS_API: Fetcher;
}

const API_PATH_PREFIXES = ["/runs", "/workflows", "/compliance", "/policies", "/decisions", "/audit", "/health", "/reasoners"];

export const onRequest: PagesFunction<Env> = async (context) => {
  const { pathname } = new URL(context.request.url);
  const isApiRequest = API_PATH_PREFIXES.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`));
  if (!isApiRequest) return context.next();
  return context.env.SECOPS_API.fetch(context.request);
};
