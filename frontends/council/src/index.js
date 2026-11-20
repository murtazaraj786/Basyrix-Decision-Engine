import { createFrontendWorker } from "../../shared/frontend.js";
import { withAccessPerimeter } from "../../shared/access-perimeter.js";

// Internal app: behind Basyrix Zero Trust (shared/access-perimeter.js), then its own session.
export default withAccessPerimeter(createFrontendWorker({
  requiredSurface: "council",
  page: "/council.html",
  aliases: ["/council"],
  redirects: {
    "/automation": "https://auto.basyrix.com/",
    "/automation.html": "https://auto.basyrix.com/",
    "/auto": "https://auto.basyrix.com/",
    "/monitor": "https://secops.basyrix.com/",
    "/monitor.html": "https://secops.basyrix.com/",
    "/secops": "https://secops.basyrix.com/",
    "/fabric": "https://deceng.basyrix.com/",
    "/fabric.html": "https://deceng.basyrix.com/",
    "/deceng": "https://deceng.basyrix.com/",
    "/atlas": "https://atlas.basyrix.com/",
    "/atlas.html": "https://atlas.basyrix.com/",
  },
  apiRoutes: [
    { binding: "COUNCIL_API", prefixes: ["/workspaces"], startsWith: ["/council/"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
}));
