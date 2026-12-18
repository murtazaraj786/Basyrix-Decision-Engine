import { createFrontendWorker } from "../../shared/frontend.js";

// access.basyrix.com: Basyrix Access (app/access.html, API in rust/access-api).
// Same surface as Business Operations: the API enforces read, write and approve per caller.
export default createFrontendWorker({
  requiredSurface: "operate",
  page: "/access.html",
  redirects: {
    "/operate": "https://operate.basyrix.com/",
    "/operate.html": "https://operate.basyrix.com/",
    "/monitor": "https://secops.basyrix.com/",
    "/monitor.html": "https://secops.basyrix.com/",
    "/secops": "https://secops.basyrix.com/",
  },
  apiRoutes: [
    { binding: "ACCESS_API", prefixes: ["/access"] },
    { binding: "AUTH_API", prefixes: ["/auth"] },
  ],
});
