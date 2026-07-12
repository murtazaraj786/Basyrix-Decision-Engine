/**
 * Catch-all Pages Function — see app/functions/[[path]].ts for the full rationale.
 * appv0/index.html already calls fetch("/runs") and fetch("/compliance") directly;
 * this is what makes those same-origin calls actually resolve to the live engine.
 */
interface Env {
  SECOPS_API: Fetcher;
}

export const onRequest: PagesFunction<Env> = async (context) => {
  return context.env.SECOPS_API.fetch(context.request);
};
