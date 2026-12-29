/**
 * Keeps rendered pages in Cloudflare's cache at each location, so a visit does not rebuild the page.
 * Every page is the same for every visitor: nothing in app/ reads cookies or request headers.
 *
 * The key includes the deployed version. Pages link to hashed scripts that only exist in their own
 * release, so a page kept from an older release would load without styles or code.
 */
const EDGE_SECONDS = 3600;

type Waiter = { waitUntil(promise: Promise<unknown>): void };
type PageCache = Pick<Cache, "match" | "put">;

/** Only plain page views. Client-side navigation asks for a different format at the same address. */
export function isPageView(request: Request): boolean {
  const url = new URL(request.url);
  return request.method === "GET" && !url.search && !url.pathname.includes(".") && !request.headers.has("rsc")
    && !request.headers.has("authorization") && !request.headers.has("range")
    && (request.headers.get("accept") ?? "").includes("text/html");
}

export async function cachedPage(
  request: Request, version: string | undefined, cache: PageCache | undefined, ctx: Waiter, render: () => Promise<Response>
): Promise<Response> {
  if (!version || !cache || !isPageView(request)) return render();
  const url = new URL(request.url);
  const key = new Request(`${url.origin}/__page-cache/${version}${url.pathname}`);
  const hit = await cache.match(key).catch(() => undefined);
  if (hit) return forBrowser(hit, "HIT");

  const response = await render();
  if (response.status !== 200 || response.headers.has("set-cookie") || !(response.headers.get("content-type") ?? "").includes("text/html")) return response;
  const [kept, sent] = response.body ? response.body.tee() : [null, null];
  const stored = new Response(kept, response);
  stored.headers.set("cache-control", `public, max-age=${EDGE_SECONDS}`);
  stored.headers.delete("vary");
  ctx.waitUntil(cache.put(key, stored).catch(() => {})); // a page that cannot be kept is still served
  return forBrowser(new Response(sent, response), "MISS");
}

/** Browsers check back each time, so a release shows at once. */
function forBrowser(response: Response, state: string): Response {
  const out = new Response(response.body, response);
  out.headers.set("cache-control", "public, max-age=0, must-revalidate");
  out.headers.set("vary", "RSC, Accept");
  out.headers.set("x-page-cache", state);
  return out;
}
