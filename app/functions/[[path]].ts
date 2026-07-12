/**
 * Catch-all Pages Function. A `[[path]]` Function is invoked for every request
 * regardless of whether a static file exists at that path -- Pages does not
 * silently prefer the static asset, despite what the docs summary might
 * suggest. `context.next()` is the explicit, documented way to fall through to
 * static asset serving first; only requests that don't match a static file
 * (the Decision Engine API surface: /runs, /workflows, /compliance, /policies,
 * /decisions, /audit, /health, /reasoners) reach the secops-api Worker below,
 * over a service binding -- no public URL, no CORS, same-origin from the
 * browser's point of view.
 */
interface Env {
  SECOPS_API: Fetcher;
}

export const onRequest: PagesFunction<Env> = async (context) => {
  const assetResponse = await context.next();
  if (assetResponse.status !== 404) return assetResponse;
  return context.env.SECOPS_API.fetch(context.request);
};
