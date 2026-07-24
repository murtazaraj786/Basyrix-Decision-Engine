/**
 * Catch-all Pages Function. A `[[path]]` Function is invoked for every request,
 * including ones with a matching static file -- Pages does not silently
 * prefer the asset. Falling back on `context.next()` status codes doesn't
 * work either: Cloudflare Pages' default 404 handling serves index.html with
 * a 200 for unmatched paths (single-page-app style), so an unmatched /health
 * would look "found" and never reach the Worker below. Route by an explicit
 * allowlist of real API paths per backend instead -- everything else falls
 * through to context.next() for normal static/SPA-fallback handling. Forwarded
 * over service bindings -- no public URL, no CORS, same-origin from the
 * browser's point of view.
 *
 * secops-api, council-api, automations-api, and the SecOps Monitor (soc-monitor) Worker are
 * four independent Workers, each with their own /health route; only automations-api's is
 * reachable through this proxy (under /automations/*) since the prefix lists below don't
 * overlap otherwise -- hit each Worker's own basyrix-<service>.<subdomain>.workers.dev URL
 * directly for an out-of-band health check on the others.
 */
interface Env {
  SECOPS_API: Fetcher;
  COUNCIL_API: Fetcher;
  AUTOMATIONS_API: Fetcher;
  SOC_MONITOR_API: Fetcher;
}

const SECOPS_PATH_PREFIXES = ["/runs", "/workflows", "/compliance", "/policies", "/decisions", "/audit", "/health", "/reasoners"];
const AUTOMATIONS_PATH_PREFIXES = ["/automations"];
// monitor.html's backend -- dashboard/threat/indicator reads, feed-sync + indicator-add writes,
// and the council-review bridge (see secops/soc-monitor/worker/src/index.ts).
const SOC_MONITOR_PATH_PREFIXES = ["/dashboard", "/indicators", "/council-reviews", "/ingest", "/integrations"];

function matchesPrefix(pathname: string, prefixes: string[]): boolean {
  return prefixes.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`));
}

// council-api has no bare "GET /council" route (only /council/deliberate, /council/sessions/:id) --
// matching "/council" exactly would collide with Cloudflare Pages' clean-URL redirect of
// council.html -> /council, hijacking the static page request into a 404 from the Worker instead
// of letting it fall through to context.next(). "/workspaces" has no such collision (no
// workspaces.html page exists) so its bare exact match (POST /workspaces) stays legitimate.
function matchesCouncilApi(pathname: string): boolean {
  return pathname === "/workspaces" || pathname.startsWith("/workspaces/") || pathname.startsWith("/council/");
}

export const onRequest: PagesFunction<Env> = async (context) => {
  const { pathname } = new URL(context.request.url);
  if (matchesCouncilApi(pathname)) return context.env.COUNCIL_API.fetch(context.request);
  if (matchesPrefix(pathname, AUTOMATIONS_PATH_PREFIXES)) return context.env.AUTOMATIONS_API.fetch(context.request);
  if (matchesPrefix(pathname, SECOPS_PATH_PREFIXES)) return context.env.SECOPS_API.fetch(context.request);
  if (matchesPrefix(pathname, SOC_MONITOR_PATH_PREFIXES)) return context.env.SOC_MONITOR_API.fetch(context.request);
  return context.next();
};
