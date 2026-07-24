import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  page: "/council.html",
  aliases: ["/council"],
  apiRoutes: [
    { binding: "COUNCIL_API", prefixes: ["/workspaces"], startsWith: ["/council/"] },
  ],
});
