import { createFrontendWorker } from "../../shared/frontend.js";

export default createFrontendWorker({
  page: "/fabric.html",
  aliases: ["/fabric", "/deceng", "/decision-engine"],
  apiRoutes: [],
});
