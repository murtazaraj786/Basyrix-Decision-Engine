/**
 * Catch-all Pages Function. Cloudflare Pages serves static assets (index.html,
 * automation.html) first — this only runs for paths with no matching static file,
 * i.e. the Decision Engine API surface (/runs, /workflows, /compliance, /policies,
 * /decisions, /audit, /health, /reasoners). Forwards verbatim to the secops-api
 * Worker over a service binding — no public URL, no CORS, same-origin from the
 * browser's point of view.
 */
interface Env {
  SECOPS_API: Fetcher;
}

export const onRequest: PagesFunction<Env> = async (context) => {
  return context.env.SECOPS_API.fetch(context.request);
};
