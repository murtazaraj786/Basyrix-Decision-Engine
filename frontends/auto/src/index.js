import { createFrontendWorker } from "../../shared/frontend.js";
import { withAccessPerimeter } from "../../shared/access-perimeter.js";

// Internal app: behind Basyrix Zero Trust (shared/access-perimeter.js), then its own session.
export default withAccessPerimeter(createFrontendWorker({
  requiredSurface: "automation",
  page: "/automation.html",
  aliases: ["/automation"],
  redirects: {
    "/council": "https://council.basyrix.com/",
    "/council.html": "https://council.basyrix.com/",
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
    { binding: "AUTOMATIONS_API", prefixes: ["/automations"] },
    { binding: "SECOPS_API", prefixes: ["/runs", "/workflows", "/compliance", "/policies", "/decisions", "/audit", "/health", "/reasoners"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
}));
