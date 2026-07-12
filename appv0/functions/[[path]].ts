/**
 * Catch-all Pages Function — see app/functions/[[path]].ts for the full rationale
 * (in particular: context.next() is required to fall through to static assets,
 * a [[path]] Function does not get skipped for paths that have a matching file).
 * appv0/index.html already calls fetch("/runs") and fetch("/compliance") directly;
 * this is what makes those same-origin calls actually resolve to the live engine.
 */
interface Env {
  SECOPS_API: Fetcher;
}

export const onRequest: PagesFunction<Env> = async (context) => {
  const assetResponse = await context.next();
  if (assetResponse.status !== 404) return assetResponse;
  return context.env.SECOPS_API.fetch(context.request);
};
