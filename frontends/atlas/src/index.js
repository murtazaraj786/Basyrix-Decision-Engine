import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  requiredSurface: "atlas",
  // The real Astro build's own homepage, not a hand-rolled shell -- see wrangler.toml. "/atlas"
  // stays as a convenience alias to the same homepage for anyone with an old bookmark/link.
  page: "/index.html",
  aliases: ["/atlas"],
  redirects: {
    "/automation": "https://auto.basyrix.com/",
    "/automation.html": "https://auto.basyrix.com/",
    "/auto": "https://auto.basyrix.com/",
    "/council": "https://council.basyrix.com/",
    "/council.html": "https://council.basyrix.com/",
    "/monitor": "https://secops.basyrix.com/",
    "/monitor.html": "https://secops.basyrix.com/",
    "/secops": "https://secops.basyrix.com/",
    "/fabric": "https://deceng.basyrix.com/",
    "/fabric.html": "https://deceng.basyrix.com/",
    "/deceng": "https://deceng.basyrix.com/",
    // The Astro site's own layout (soc-response-atlas/src/layouts/Base.astro) links directly to
    // these two shared app-family utility pages, which live in the shared app/ directory that
    // atlas no longer serves assets from (it serves the real Astro build instead) -- redirect
    // rather than duplicating the pages into the Astro site's own public/ directory.
    "/login.html": "https://secops.basyrix.com/login.html",
    "/access-denied.html": "https://secops.basyrix.com/access-denied.html",
  },
  apiRoutes: [{ binding: "AUTH_API", prefixes: ["/auth"] }],
});
