/** Cloudflare Worker entry point for the vinext-starter template. */
import { handleImageOptimization, DEFAULT_DEVICE_SIZES, DEFAULT_IMAGE_SIZES } from "vinext/server/image-optimization";
import handler from "vinext/server/app-router-entry";
import { serveMedia } from "./media";
import { cachedPage } from "./page-cache";

interface Env {
  ASSETS: Fetcher;
  DB: D1Database;
  CF_VERSION?: { id: string };
  IMAGES: {
    input(stream: ReadableStream): {
      transform(options: Record<string, unknown>): {
        output(options: { format: string; quality: number }): Promise<{ response(): Response }>;
      };
    };
  };
}

interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
}

// Image security config. SVG sources with .svg extension auto-skip the
// optimization endpoint on the client side (served directly, no proxy).
// To route SVGs through the optimizer (with security headers), set
// dangerouslyAllowSVG: true in next.config.js and uncomment below:
// const imageConfig: ImageConfig = { dangerouslyAllowSVG: true };

const worker = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    // basyrix.com is canonical; www (a Worker custom domain) redirects to it.
    if (url.hostname === "www.basyrix.com") {
      url.hostname = "basyrix.com";
      return Response.redirect(url.toString(), 301);
    }

    // Product clips need byte ranges for Safari; wrangler routes /product/* here first.
    if (url.pathname.startsWith("/product/")) {
      const media = await serveMedia(request, env.ASSETS);
      const tagged = new Response(media.body, media);
      tagged.headers.set("x-served-by", "basyrix-marketing");
      return tagged;
    }

    if (url.pathname === "/_vinext/image") {
      const allowedWidths = [...DEFAULT_DEVICE_SIZES, ...DEFAULT_IMAGE_SIZES];
      return handleImageOptimization(request, {
        fetchAsset: (path) => env.ASSETS.fetch(new Request(new URL(path, request.url))),
        transformImage: async (body, { width, format, quality }) => {
          const result = await env.IMAGES.input(body).transform(width > 0 ? { width } : {}).output({ format, quality });
          return result.response();
        },
      }, allowedWidths);
    }

    const edge = typeof caches === "undefined" ? undefined : (caches as unknown as { default: Cache }).default;
    const response = await cachedPage(request, env.CF_VERSION?.id, edge, ctx, () => handler.fetch(request, env, ctx));
    // Lets the deploy workflow confirm basyrix.com is served by this Worker.
    const tagged = new Response(response.body, response);
    tagged.headers.set("x-served-by", "basyrix-marketing");
    return tagged;
  },
};

export default worker;
