import { createFrontendWorker } from "../../shared/frontend.js";
import { withAccessPerimeter } from "../../shared/access-perimeter.js";

// Internal app: behind Basyrix Zero Trust (shared/access-perimeter.js), then its own session.
export default withAccessPerimeter(createFrontendWorker({
  requiredSurface: "deceng",
  page: "/fabric.html",
  aliases: ["/fabric", "/deceng", "/decision-engine"],
  redirects: {
    "/automation": "https://auto.basyrix.com/",
    "/automation.html": "https://auto.basyrix.com/",
    "/auto": "https://auto.basyrix.com/",
    "/council": "https://council.basyrix.com/",
    "/council.html": "https://council.basyrix.com/",
    "/monitor": "https://secops.basyrix.com/",
    "/monitor.html": "https://secops.basyrix.com/",
    "/secops": "https://secops.basyrix.com/",
    "/atlas": "https://atlas.basyrix.com/",
    "/atlas.html": "https://atlas.basyrix.com/",
  },
  apiRoutes: [
    { binding: "SECOPS_API", prefixes: ["/baselines"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
}));
