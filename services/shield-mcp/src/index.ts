/**
 * shield-mcp -- the Basyrix Shield plugin for ChatGPT, served as an MCP server at
 * https://spyshield.basyrix.com/mcp (the Shield frontend forwards /mcp and the protected-resource
 * metadata here).
 *
 * What it gives the assistant:
 *   check_link            any pasted message or URL against the spyware/malware indicator sets
 *   get_hunt_guide        step-by-step checks a person can do on their own phone
 *   check_device_findings what they found, run through the same detection engine as a scan
 *   scan_device_file      a widget that reads an iPhone sysdiagnose / Android bug report locally
 *   list_scans, get_scan  their Basyrix Shield history
 *   get_shield_account    their plan, and what Pro adds
 *
 * Design rules:
 *  - Detection happens in spyshield-api, never here. This Worker validates the user's OAuth token
 *    (issued by auth-api for exactly this resource) and calls spyshield-api as that user, so plan
 *    gating (Free/Pro) is identical to the web and Android apps.
 *  - Stateless Streamable HTTP: every POST is one JSON-RPC message answered with JSON. No sessions
 *    to lose when a Worker isolate is recycled.
 *  - The device-file widget parses the file inside ChatGPT's sandboxed frame. The file itself never
 *    leaves the device; only extracted indicators reach the submit tool.
 */
import { authenticate, type AuthContext, type AuthEnv } from "../../shared/auth";
import { huntGuide, type Platform } from "./hunt";
import { isEmptyReport, PERMISSIONS, toSubmission, type DeviceFindings } from "./report";
import { WIDGET_HTML } from "./widget.generated";

export interface Env extends AuthEnv {
  SPYSHIELD_API: Fetcher;
  /** The canonical resource identifier tokens must be issued for. */
  MCP_RESOURCE?: string;
  /** The OAuth issuer (auth-api, reached through the Shield site). */
  OAUTH_ISSUER?: string;
}

const SERVER_INFO = { name: "basyrix-shield", title: "Basyrix Shield", version: "1.0.0" };
const SUPPORTED_PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26"];
const WIDGET_URI = "ui://basyrix-shield/scan-device-file.html";
const WIDGET_MIME = "text/html;profile=mcp-app";
const SITE = "https://spyshield.basyrix.com";

const resource = (env: Env) => env.MCP_RESOURCE ?? `${SITE}/mcp`;
const issuer = (env: Env) => (env.OAUTH_ISSUER ?? SITE).replace(/\/+$/, "");
const resourceMetadataUrl = (env: Env) => `${new URL(resource(env)).origin}/.well-known/oauth-protected-resource`;

function protectedResourceMetadata(env: Env) {
  return {
    resource: resource(env),
    authorization_servers: [issuer(env)],
    scopes_supported: ["spyshield"],
    bearer_methods_supported: ["header"],
    resource_name: "Basyrix Shield",
    resource_documentation: `${SITE}/`,
  };
}

// ---------------------------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------------------------

const NOAUTH = [{ type: "noauth" }];
const OAUTH = [{ type: "oauth2", scopes: ["spyshield"] }];
/** A tool that works signed out but gives more (Pro detail) when signed in. */
const OPTIONAL_AUTH = [{ type: "noauth" }, { type: "oauth2", scopes: ["spyshield"] }];

const platformSchema = { type: "string", enum: ["ios", "android"], description: "ios for iPhone/iPad, android for Android phones." };

const TOOLS = [
  {
    name: "check_link",
    title: "Check a message or link",
    description:
      "Check a suspicious text message, email or URL against known mercenary spyware, stalkerware and malware infrastructure. Use whenever the user pastes or describes a message or link they were sent. Works without an account; Pro accounts see full detail on every finding.",
    inputSchema: {
      type: "object",
      properties: { text: { type: "string", description: "The message text and/or URL(s), exactly as received.", maxLength: 10000 } },
      required: ["text"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true },
    securitySchemes: OPTIONAL_AUTH,
  },
  {
    name: "get_hunt_guide",
    title: "Get the device check guide",
    description:
      "Get the step-by-step guide for checking an iPhone or Android phone for spyware by hand: where each setting is, what to look for, red flags, and which field of check_device_findings each answer goes in. Call this first when the user wants to check their phone, then walk them through the steps one at a time.",
    inputSchema: { type: "object", properties: { platform: platformSchema }, required: ["platform"], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true },
    securitySchemes: NOAUTH,
  },
  {
    name: "check_device_findings",
    title: "Check what you found on your phone",
    description:
      "Run what the user found on their own phone (apps, device admins, accessibility services, notification access, configuration profiles, domains, files, settings) through Basyrix Shield's detection engine. Saves a scan to their history. Only include things the user actually reported; never guess. Requires a Basyrix Shield account (free or Pro).",
    inputSchema: {
      type: "object",
      properties: {
        platform: platformSchema,
        device: {
          type: "object",
          properties: {
            model: { type: "string" },
            os_version: { type: "string", description: "e.g. 17.6.1 or 14" },
            security_patch: { type: "string", description: "Android security update date, YYYY-MM-DD" },
          },
          additionalProperties: false,
        },
        apps: {
          type: "array",
          maxItems: 200,
          description: "Apps the user flagged or was asked about. One entry per app; combine every flag for the same app into one entry.",
          items: {
            type: "object",
            properties: {
              name: { type: "string", description: "Name as shown in Settings." },
              package_id: { type: "string", description: "Android package name (com.example.app) if the user can see it." },
              from_store: { type: "boolean", description: "true if App details says it was installed from Google Play / the maker's store; false if not. Omit if unknown." },
              icon_visible: { type: "boolean", description: "false if the app has no icon in the home screen or app drawer." },
              has_accessibility: { type: "boolean", description: "Its accessibility service is turned on." },
              is_device_admin: { type: "boolean", description: "It is listed as an active device admin app." },
              reads_notifications: { type: "boolean", description: "It has notification access." },
              permissions: { type: "array", items: { type: "string", enum: Object.keys(PERMISSIONS) }, description: "Permissions the app holds." },
            },
            required: ["name"],
            additionalProperties: false,
          },
        },
        profiles: { type: "array", items: { type: "string" }, maxItems: 50, description: "iOS configuration profile / MDM names or identifiers." },
        domains: { type: "array", items: { type: "string" }, maxItems: 200, description: "Domains or server addresses (e.g. an MDM server)." },
        urls: { type: "array", items: { type: "string" }, maxItems: 100 },
        emails: { type: "array", items: { type: "string" }, maxItems: 50 },
        ips: { type: "array", items: { type: "string" }, maxItems: 100 },
        file_names: { type: "array", items: { type: "string" }, maxItems: 200, description: "Suspicious file names, e.g. unexpected .apk files in Downloads." },
        file_hashes: { type: "array", items: { type: "string" }, maxItems: 100, description: "SHA-256 hashes, if the user has them." },
        posture: {
          type: "object",
          properties: {
            rooted: { type: "boolean", description: "Jailbroken (iOS) or rooted (Android)." },
            unknown_sources: { type: "boolean", description: "Android: any app may install unknown apps." },
            play_protect: { type: "boolean", description: "Android: Play Protect scanning is on." },
            developer_options: { type: "boolean" },
            adb_enabled: { type: "boolean", description: "Android: USB debugging is on." },
            lockdown_mode: { type: "boolean", description: "iOS: Lockdown Mode is on." },
          },
          additionalProperties: false,
        },
      },
      required: ["platform"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false, idempotentHint: false },
    securitySchemes: OAUTH,
  },
  {
    name: "scan_device_file",
    title: "Scan a diagnostic file",
    description:
      "Open the Basyrix Shield scanner for an iPhone sysdiagnose (.tar.gz) or Android bug report (.zip). The file is read inside the scanner on the user's device and only extracted indicators are sent. Offer this after the manual checks, or when the user already has the file. Requires a Basyrix Shield account.",
    inputSchema: { type: "object", properties: { platform: platformSchema }, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true },
    securitySchemes: OAUTH,
    _meta: {
      ui: { resourceUri: WIDGET_URI },
      "openai/outputTemplate": WIDGET_URI,
      "openai/toolInvocation/invoking": "Opening the scanner",
      "openai/toolInvocation/invoked": "Scanner ready",
    },
  },
  {
    name: "submit_device_scan",
    title: "Submit extracted indicators",
    description: "Used by the scanner widget only: submits the indicators it extracted from a diagnostic file.",
    inputSchema: {
      type: "object",
      properties: {
        platform: platformSchema,
        source: { type: "string", enum: ["sysdiagnose", "bugreport"] },
        device: { type: "object" },
        artifacts: { type: "object" },
      },
      required: ["platform", "source", "artifacts"],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false, idempotentHint: false },
    securitySchemes: OAUTH,
    _meta: { ui: { visibility: ["app"] } },
  },
  {
    name: "list_scans",
    title: "List my scans",
    description: "List the user's recent Basyrix Shield scans and checks, newest first, with their verdicts.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true },
    securitySchemes: OAUTH,
  },
  {
    name: "get_scan",
    title: "Get a scan",
    description: "Get one scan's full result: verdict, every finding, evidence and what to do about it.",
    inputSchema: { type: "object", properties: { id: { type: "string" } }, required: ["id"], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true },
    securitySchemes: OAUTH,
  },
  {
    name: "get_shield_account",
    title: "Get my Shield plan",
    description: "Get the user's Basyrix Shield plan (free, pro or enterprise) and what it includes. Use when findings are locked, to explain what Pro adds.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true },
    securitySchemes: OAUTH,
  },
].map((tool) => ({ ...tool, _meta: { ...("_meta" in tool ? tool._meta : {}), securitySchemes: tool.securitySchemes } }));

// ---------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------

type ToolResult = { content: { type: "text"; text: string }[]; structuredContent?: Record<string, unknown>; isError?: boolean; _meta?: Record<string, unknown> };

const text = (t: string, structured?: Record<string, unknown>, extra: Partial<ToolResult> = {}): ToolResult => ({
  content: [{ type: "text", text: t }],
  ...(structured ? { structuredContent: structured } : {}),
  ...extra,
});

function signInRequired(env: Env, description = "Sign in to Basyrix Shield (free) to use this.") {
  return text(description, undefined, {
    isError: true,
    _meta: { "mcp/www_authenticate": [`Bearer resource_metadata="${resourceMetadataUrl(env)}", error="invalid_token", error_description="${description}"`] },
  });
}

interface Finding {
  title: string;
  severity: string;
  confidence?: string;
  family?: string;
  detail?: string;
  locked?: boolean;
  remediation?: string[];
  evidence?: { type: string; value: string }[];
}
interface Result {
  id?: string;
  verdict: string;
  summary: string;
  findings: Finding[];
  plan?: string;
  locked_count?: number;
  indicators_checked?: number;
  created_at?: string;
}

const VERDICT_LABEL: Record<string, string> = {
  compromised: "COMPROMISED -- known spyware indicators found",
  suspicious: "SUSPICIOUS -- warning signs that need a closer look",
  at_risk: "AT RISK -- no spyware found, but settings leave the phone exposed",
  clean: "No known spyware indicators found in what was checked",
};

/** A model-readable account of a result. States what was checked, never more. */
function describe(result: Result, scope: string): string {
  const lines = [`${VERDICT_LABEL[result.verdict] ?? result.verdict}`, result.summary];
  if (result.indicators_checked) lines.push(`Checked against ${result.indicators_checked.toLocaleString("en-US")} known indicators. Scope: ${scope}.`);
  for (const f of result.findings) {
    if (f.locked) {
      lines.push(`- [${f.severity}] ${f.title} (details are part of Basyrix Shield Pro)`);
      continue;
    }
    lines.push(`- [${f.severity}${f.confidence ? `, ${f.confidence} confidence` : ""}] ${f.title}${f.family ? ` -- ${f.family}` : ""}`);
    if (f.detail) lines.push(`  ${f.detail}`);
    for (const step of (f.remediation ?? []).slice(0, 4)) lines.push(`  * ${step}`);
  }
  if (result.locked_count) {
    lines.push(
      `${result.locked_count} finding(s) are locked on the free plan. The verdict above already counts them -- the user is never told "clean" over a hit. Pro (${SITE}/#plans) shows the spyware family, evidence and removal steps.`
    );
  }
  if (result.verdict === "clean") lines.push("This only covers what was checked. A clean result is not proof the phone is clean; a diagnostic-file scan checks far more.");
  return lines.join("\n");
}

// ---------------------------------------------------------------------------------------------
// Calling spyshield-api as the user
// ---------------------------------------------------------------------------------------------

async function shieldApi(env: Env, path: string, init: { method?: string; body?: unknown; authorization?: string | null } = {}) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (init.authorization) headers.authorization = init.authorization;
  const res = await env.SPYSHIELD_API.fetch(
    new Request(`${SITE}${path}`, { method: init.method ?? "GET", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) })
  );
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: res.status, body };
}

function apiError(status: number, body: Record<string, unknown>): ToolResult {
  const detail = typeof body.detail === "string" ? body.detail : `Basyrix Shield returned an error (${status}).`;
  return text(detail, undefined, { isError: true });
}

/** The caller's identity, if they presented a token issued for this server. */
async function identify(request: Request, env: Env): Promise<{ auth: AuthContext | null; header: string | null; invalid: boolean }> {
  const header = request.headers.get("authorization");
  if (!header) return { auth: null, header: null, invalid: false };
  const auth = await authenticate({ req: { header: (n: string) => request.headers.get(n) ?? undefined }, env, json: (d, s) => Response.json(d, { status: s }) });
  if (auth instanceof Response || auth.kind !== "oauth" || auth.audience !== resource(env) || !auth.grants?.includes("spyshield:write")) {
    return { auth: null, header: null, invalid: true };
  }
  return { auth, header, invalid: false };
}

async function callTool(env: Env, name: string, args: Record<string, unknown>, who: { auth: AuthContext | null; header: string | null }): Promise<ToolResult> {
  const needAuth = TOOLS.find((t) => t.name === name)?.securitySchemes === OAUTH;
  if (needAuth && !who.auth) return signInRequired(env);

  switch (name) {
    case "check_link": {
      const input = typeof args.text === "string" ? args.text : "";
      const { status, body } = await shieldApi(env, "/spyshield/public/check-link", { method: "POST", body: { text: input }, authorization: who.header });
      if (status !== 200) return apiError(status, body);
      const result = body as unknown as Result;
      return text(describe(result, `the link(s) ${((body.urls as string[]) ?? []).join(", ")}`), { kind: "link", ...body });
    }

    case "get_hunt_guide": {
      const platform: Platform = args.platform === "ios" ? "ios" : "android";
      const steps = huntGuide(platform);
      const outline = steps.map((s, i) => `${i + 1}. ${s.title}${s.report_as ? ` -> ${s.report_as}` : ""}`).join("\n");
      return text(
        `Device check guide for ${platform === "ios" ? "iPhone" : "Android"} (${steps.length} steps). Walk the user through one step at a time, starting with safety. Then call check_device_findings with only what they report.\n${outline}`,
        { platform, steps }
      );
    }

    case "check_device_findings": {
      const submission = toSubmission(args as unknown as DeviceFindings);
      if (isEmptyReport(submission)) {
        return text("Nothing to check yet: the report has no apps, profiles, domains, files, settings or OS version. Walk the user through get_hunt_guide first.", undefined, { isError: true });
      }
      const { status, body } = await shieldApi(env, "/spyshield/scans", { method: "POST", body: submission, authorization: who.header });
      if (status !== 200) return apiError(status, body);
      return text(describe(body as unknown as Result, "what the user reported from their phone's settings"), { kind: "manual", ...body });
    }

    case "scan_device_file": {
      const { status, body } = await shieldApi(env, "/spyshield/me", { authorization: who.header });
      if (status !== 200) return apiError(status, body);
      const platform = args.platform === "ios" || args.platform === "android" ? args.platform : null;
      return text(
        "The Basyrix Shield scanner is open. The user picks their sysdiagnose (.tar.gz) or bug report (.zip) in it; it's read on their device and the result appears in the scanner. Wait for them to finish, then help them understand the result.",
        { platform, plan: body.plan }
      );
    }

    case "submit_device_scan": {
      const source = args.source === "sysdiagnose" || args.source === "bugreport" ? args.source : null;
      if (!source) return text("source must be sysdiagnose or bugreport", undefined, { isError: true });
      const { status, body } = await shieldApi(env, "/spyshield/scans", {
        method: "POST",
        body: { platform: args.platform, source, device: args.device ?? {}, artifacts: args.artifacts ?? {} },
        authorization: who.header,
      });
      if (status !== 200) return apiError(status, body);
      return text(describe(body as unknown as Result, `a ${source} from the user's phone`), { kind: "file", ...body });
    }

    case "list_scans": {
      const { status, body } = await shieldApi(env, "/spyshield/scans", { authorization: who.header });
      if (status !== 200) return apiError(status, body);
      const scans = (Array.isArray(body) ? body : []) as { id: string; created_at: string; platform: string; source: string; verdict: string; families?: string[] }[];
      if (!scans.length) return text("No scans yet.", { scans: [] });
      return text(
        scans
          .slice(0, 25)
          .map((s) => `${s.created_at.slice(0, 10)}  ${s.platform}/${s.source}  ${s.verdict}${s.families?.length ? ` (${s.families.join(", ")})` : ""}  id=${s.id}`)
          .join("\n"),
        { scans }
      );
    }

    case "get_scan": {
      const id = typeof args.id === "string" ? args.id : "";
      if (!/^[A-Za-z0-9_-]{1,80}$/.test(id)) return text("invalid scan id", undefined, { isError: true });
      const { status, body } = await shieldApi(env, `/spyshield/scans/${id}`, { authorization: who.header });
      if (status !== 200) return apiError(status, body);
      return text(describe(body as unknown as Result, `scan ${id}`), { kind: "scan", ...body });
    }

    case "get_shield_account": {
      const { status, body } = await shieldApi(env, "/spyshield/me", { authorization: who.header });
      if (status !== 200) return apiError(status, body);
      const plan = String(body.plan);
      return text(
        plan === "free"
          ? `Free plan. Every scan runs every detector and the verdict always counts every finding, but only Pegasus findings show full detail. Pro (${SITE}/#plans) shows the family, evidence and removal steps for every finding.`
          : `${plan === "pro" ? "Pro" : "Business"} plan: full detail on every finding.`,
        { plan, entitlements: body.entitlements }
      );
    }
  }
  return text(`Unknown tool: ${name}`, undefined, { isError: true });
}

// ---------------------------------------------------------------------------------------------
// JSON-RPC over Streamable HTTP
// ---------------------------------------------------------------------------------------------

type RpcRequest = { jsonrpc: "2.0"; id?: string | number | null; method: string; params?: Record<string, unknown> };

const rpcResult = (id: RpcRequest["id"], result: unknown) => Response.json({ jsonrpc: "2.0", id, result });
const rpcError = (id: RpcRequest["id"] | null, code: number, message: string, status = 200) => Response.json({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, { status });

function widgetResource() {
  return {
    uri: WIDGET_URI,
    name: "scan-device-file",
    title: "Basyrix Shield scanner",
    mimeType: WIDGET_MIME,
    _meta: {
      ui: {
        prefersBorder: true,
        // Nothing to fetch: the parser is inlined and the result comes back through tools/call.
        csp: { connectDomains: [], resourceDomains: [] },
      },
      "openai/widgetDescription":
        "Basyrix Shield's on-device scanner. The user selects an iPhone sysdiagnose or Android bug report; it is parsed locally and the verdict is shown here.",
    },
  };
}

async function handleRpc(request: Request, env: Env): Promise<Response> {
  let msg: RpcRequest;
  try {
    msg = (await request.json()) as RpcRequest;
  } catch {
    return rpcError(null, -32700, "parse error", 400);
  }
  if (Array.isArray(msg)) return rpcError(null, -32600, "batch requests are not supported", 400);
  if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return rpcError(null, -32600, "invalid request", 400);

  // Notifications (no id) get no body.
  if (msg.id === undefined) return new Response(null, { status: 202 });

  const who = await identify(request, env);
  if (who.invalid) {
    // A presented-but-bad token is an HTTP-level 401, so the client knows to refresh or re-link.
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32001, message: "invalid or expired access token" } }), {
      status: 401,
      headers: { "content-type": "application/json", "www-authenticate": `Bearer resource_metadata="${resourceMetadataUrl(env)}", error="invalid_token"` },
    });
  }

  switch (msg.method) {
    case "initialize": {
      const requested = String(msg.params?.protocolVersion ?? "");
      return rpcResult(msg.id, {
        protocolVersion: SUPPORTED_PROTOCOLS.includes(requested) ? requested : SUPPORTED_PROTOCOLS[0],
        capabilities: { tools: { listChanged: false }, resources: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions:
          "Basyrix Shield checks phones for mercenary spyware and stalkerware. Put the user's safety first (step 1 of get_hunt_guide). Never call a phone clean beyond what was actually checked, and never invent findings or fill in fields the user didn't report.",
      });
    }
    case "ping":
      return rpcResult(msg.id, {});
    case "tools/list":
      return rpcResult(msg.id, { tools: TOOLS });
    case "tools/call": {
      const name = String(msg.params?.name ?? "");
      if (!TOOLS.some((t) => t.name === name)) return rpcError(msg.id, -32602, `unknown tool: ${name}`);
      const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;
      try {
        return rpcResult(msg.id, await callTool(env, name, args, who));
      } catch (error) {
        console.error("tool failed:", name, error instanceof Error ? error.message : error);
        return rpcResult(msg.id, text("Basyrix Shield is unavailable right now. Try again shortly.", undefined, { isError: true }));
      }
    }
    case "resources/list":
      return rpcResult(msg.id, { resources: [widgetResource()] });
    case "resources/read": {
      if (msg.params?.uri !== WIDGET_URI) return rpcError(msg.id, -32602, "unknown resource");
      return rpcResult(msg.id, { contents: [{ ...widgetResource(), text: WIDGET_HTML }] });
    }
    case "resources/templates/list":
      return rpcResult(msg.id, { resourceTemplates: [] });
    case "prompts/list":
      return rpcResult(msg.id, { prompts: [] });
  }
  return rpcError(msg.id, -32601, `method not found: ${msg.method}`);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === "/.well-known/oauth-protected-resource" || pathname === "/.well-known/oauth-protected-resource/mcp") {
      return Response.json(protectedResourceMetadata(env), { headers: { "cache-control": "public, max-age=3600" } });
    }
    if (pathname === "/mcp") {
      if (request.method === "POST") return handleRpc(request, env);
      // Stateless server: no server-initiated stream to open, no session to delete.
      return new Response(null, { status: 405, headers: { allow: "POST" } });
    }
    return Response.json({ detail: "not found" }, { status: 404 });
  },
};

export { TOOLS, describe, WIDGET_URI };
