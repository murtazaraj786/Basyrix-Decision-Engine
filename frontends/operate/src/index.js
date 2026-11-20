import { createFrontendWorker } from "../../shared/frontend.js";
import { withAccessPerimeter } from "../../shared/access-perimeter.js";

// operate.basyrix.com: Basyrix Business Operations (app/operate.html, API in services/operate-api).
// Internal app: behind Basyrix Zero Trust (shared/access-perimeter.js), then its own session.
export default withAccessPerimeter(createFrontendWorker({
  requiredSurface: "operate",
  page: "/operate.html",
  redirects: {
    "/council": "https://council.basyrix.com/",
    "/council.html": "https://council.basyrix.com/",
    "/monitor": "https://secops.basyrix.com/",
    "/monitor.html": "https://secops.basyrix.com/",
    "/secops": "https://secops.basyrix.com/",
    "/automation": "https://auto.basyrix.com/",
    "/automation.html": "https://auto.basyrix.com/",
    "/fabric": "https://deceng.basyrix.com/",
    "/fabric.html": "https://deceng.basyrix.com/",
    "/mail": "https://mail.basyrix.com/",
    "/mail.html": "https://mail.basyrix.com/",
  },
  apiRoutes: [
    { binding: "OPERATE_API", prefixes: ["/operate"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
}));
