// Direct access to the local D1 files a `wrangler dev --persist-to` server uses, for seeding and
// for checking stored rows. Only ever opened while no dev server is running on the same directory.
import { join } from "node:path";
import { getPlatformProxy } from "wrangler";

export async function withBindings(configPath, persistDir, work) {
  // `wrangler dev --persist-to <dir>` keeps its state under <dir>/v3; the proxy wants that path.
  const proxy = await getPlatformProxy({ configPath, persist: { path: join(persistDir, "v3") } });
  try {
    return await work(proxy.env);
  } finally {
    await proxy.dispose();
    await new Promise((r) => setTimeout(r, 300));
  }
}
