import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  requiredSurface: "atlas",
  // The Atlas static build's own homepage -- see wrangler.toml. "/atlas"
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
    // The Atlas layout used to link to these two shared utility pages; keep them redirecting to the
    // app family rather than duplicating them into Atlas's own build output.
    "/login.html": "https://secops.basyrix.com/login.html",
    "/access-denied.html": "https://secops.basyrix.com/access-denied.html",
  },
  apiRoutes: [{ binding: "AUTH_API", prefixes: ["/auth"] }],
});
