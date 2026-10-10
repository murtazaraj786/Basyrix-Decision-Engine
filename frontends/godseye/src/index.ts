import { Container } from "@cloudflare/containers";
import { fetchGodseye, type Env } from "./gateway";
export class GodsEye extends Container<Env> {
  defaultPort = 4173;
  sleepAfter = "15m";
  enableInternet = true;
  envVars: Record<string, string> = { HOST: "0.0.0.0", PORT: "4173", GEV_ALLOWED_HOSTS: "godseye.basyrix.com" };
  constructor(ctx: DurableObjectState<{}>, env: Env) {
    super(ctx, env);
    // An explicit allowlist prevents unrelated Basyrix credentials entering
    // upstream's process. Browser and server Maps keys have separate restrictions.
    for (const name of ["CESIUM_ION_TOKEN", "OPENAI_API_KEY", "AISSTREAM_API_KEY", "FIRMS_MAP_KEY", "TOMTOM_API_KEY", "MAPILLARY_CLIENT_TOKEN", "OPENSKY_CLIENT_ID", "OPENSKY_CLIENT_SECRET", "LL2_API_TOKEN", "OPENSKY_LICENSED"] as const) {
      if (env[name]) this.envVars[name] = env[name];
    }
    if (env.GOOGLE_MAPS_SERVER_API_KEY) this.envVars.GOOGLE_MAPS_API_KEY = env.GOOGLE_MAPS_SERVER_API_KEY;
  }
}
export default { fetch: fetchGodseye };
