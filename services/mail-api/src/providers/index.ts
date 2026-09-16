import type { Env } from "../env";
import type { MailProvider } from "./types";
import { CloudflareMailProvider } from "./cloudflare";
import { GraphMailProvider, graphConfigFromEnv } from "./graph";

export * from "./types";
export { CloudflareMailProvider } from "./cloudflare";
export { GraphMailProvider, graphConfigFromEnv, resetTokenCacheForTests } from "./graph";

/**
 * Picks the transport for this deployment.
 *
 * Auto-detection rather than a flag, so the 365 cutover is "add four secrets and redeploy" with no
 * code change and no window where the config and the flag disagree. `MAIL_PROVIDER` forces one
 * anyway -- needed to rehearse the cutover against a real tenant, and to fall back fast if Graph
 * misbehaves after it.
 *
 * Asking for `graph` without the credentials is an error rather than a silent downgrade: a
 * deployment that believes it is on 365 and is quietly sending through Cloudflare would leak
 * externally exactly the messages the operator thought Purview was protecting.
 */
export function resolveProvider(env: Env): MailProvider {
  const graphConfig = graphConfigFromEnv(env);
  const forced = env.MAIL_PROVIDER?.trim().toLowerCase();

  if (forced === "graph") {
    if (!graphConfig) {
      throw new Error(
        "MAIL_PROVIDER=graph but Microsoft 365 is not configured -- MS_TENANT_ID, MS_CLIENT_ID, MS_CLIENT_SECRET and MS_MAILBOX are all required."
      );
    }
    return new GraphMailProvider(graphConfig);
  }
  if (forced === "cloudflare") return new CloudflareMailProvider(env);

  return graphConfig ? new GraphMailProvider(graphConfig) : new CloudflareMailProvider(env);
}
