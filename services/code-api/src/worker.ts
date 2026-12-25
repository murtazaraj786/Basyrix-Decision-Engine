/** Worker entry point. Kept apart from index.ts because the container library only loads in the Workers runtime. */
import { Container, ContainerProxy } from "@cloudflare/containers";
import app from "./index";

/** Package registries, and only for reading. Everything else, including GitHub and Basyrix itself, is refused. */
const REGISTRIES = ["registry.npmjs.org", "pypi.org", "files.pythonhosted.org"];

/** One per builder session (the Durable Object is named after the session id). It sleeps after ten idle
 * minutes and loses its disk; the draft lives in D1, so the next command simply loads it again. */
export class CodeSandbox extends Container {
  defaultPort = 8080;
  sleepAfter = "10m";
  enableInternet = false;
  interceptHttps = true;
  allowedHosts = REGISTRIES;
}
CodeSandbox.outbound = (request: Request) => {
  const url = new URL(request.url);
  if (!REGISTRIES.includes(url.hostname) || !["GET", "HEAD"].includes(request.method)) return new Response("Blocked by Basyrix Code", { status: 403 });
  return fetch(request);
};

export { ContainerProxy };
export default app;
