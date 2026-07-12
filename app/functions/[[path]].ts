/**
 * Catch-all Pages Function. A `[[path]]` Function is invoked for every request,
 * including ones with a matching static file -- Pages does not silently
 * prefer the asset. Falling back on `context.next()` status codes doesn't
 * work either: Cloudflare Pages' default 404 handling serves index.html with
 * a 200 for unmatched paths (single-page-app style), so an unmatched /health
 * would look "found" and never reach the Worker below. Route by an explicit
 * allowlist of the Decision Engine's real API paths instead -- everything
 * else falls through to context.next() for normal static/SPA-fallback
 * handling. Forwarded to the secops-api Worker over a service binding -- no
 * public URL, no CORS, same-origin from the browser's point of view.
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
