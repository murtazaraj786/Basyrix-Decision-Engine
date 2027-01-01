/** Worker entry point. Kept apart from index.ts because the container library only loads in the Workers runtime. */
import { Container, ContainerProxy } from "@cloudflare/containers";
import { GITHUB_HOSTS, githubGateway, type GithubScope } from "./egress";
import type { Env } from "./env";
import app from "./index";
import { reapIdleSandboxes } from "./sandbox";

/** One per builder session (the Durable Object is named after the session id), with the open internet. It sleeps
 * after ten idle minutes and loses its disk; the draft lives in D1, so the next command simply loads it again. */
export class CodeSandbox extends Container<Env> {
  defaultPort = 8080;
  sleepAfter = "10m";
  enableInternet = true;
  interceptHttps = true;
  private scope = "";

  async useGithub(scope: GithubScope): Promise<void> {
    if (this.scope === scope.tenant) return;
    const params = { tenant: scope.tenant };
    await this.setOutboundByHosts(Object.fromEntries(GITHUB_HOSTS.map((host) => [host, { method: "github", params }])));
    this.scope = scope.tenant;
  }
}
CodeSandbox.outboundHandlers = { github: (request: Request, env: unknown, ctx: { params?: unknown }) => githubGateway(request, env as Env, ctx.params as GithubScope | undefined) };

export { ContainerProxy };
export default {
  fetch: app.fetch,
  /** Hourly (wrangler.toml [triggers]): deallocates the containers of sessions idle for 24 hours. */
  async scheduled(_event: ScheduledEvent, env: Env, ctx: ExecutionContext) {
    ctx.waitUntil(reapIdleSandboxes(env));
  },
};
