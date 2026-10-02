import { createFrontendWorker } from "../../shared/frontend.js";

// spyshield.basyrix.com -- the public mobile-spyware scanner. Deliberately no requiredSurface:
// anyone can land on it, read how it works and check a link; scanning needs a (free) account,
// which spyshield-api enforces per route. Business features (fleet, God's Eye) are gated by plan
// inside the API, not by hiding this page.
export default createFrontendWorker({
  page: "/spyshield.html",
  aliases: ["/spyshield.html", "/scan", "/check"],
  redirects: {
    "/secops": "https://secops.basyrix.com/",
    "/council": "https://council.basyrix.com/",
  },
  apiRoutes: [
    { binding: "SPYSHIELD_API", prefixes: ["/spyshield"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
});
