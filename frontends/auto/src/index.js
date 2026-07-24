import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  page: "/automation.html",
  aliases: ["/automation"],
  apiRoutes: [
    { binding: "AUTOMATIONS_API", prefixes: ["/automations"] },
    { binding: "SECOPS_API", prefixes: ["/runs", "/workflows", "/compliance", "/policies", "/decisions", "/audit", "/health", "/reasoners"] },
  ],
});
