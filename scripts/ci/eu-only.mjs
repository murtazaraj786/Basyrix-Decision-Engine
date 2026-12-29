#!/usr/bin/env node
/**
 * Keeps customer data in the EU. Runs on every pull request, and again before every release.
 *
 *   node scripts/ci/eu-only.mjs          check every Worker's config in the repository
 *   node scripts/ci/eu-only.mjs --live   also ask Cloudflare that each store is locked to the EU
 *
 * It fails closed: a store it does not recognise, or a setting it cannot read, stops the release.
 * To add a database, create it with `jurisdiction: eu` (it cannot be added later) and list it here.
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { activeApis } from "./plan.mjs";

export const DATABASES = {
  "auth-eu": "6ee6fdec-4c04-46ec-b60d-b309c5a8e941",
  "secops-portal-eu": "5a7fbf63-9e5d-4a37-819c-c955696e4811",
  "secops-eu": "a6887c62-9b60-4bec-8fe6-cae790d16984",
  "council-eu": "83e893e6-dbc4-4373-9eac-6c81fdde5015",
  "automations-eu": "5e419750-7574-4128-8faf-075ce49c7024",
  "operate-eu": "4a9dcdfe-fa55-4d1e-a8be-94d37be3570d",
  "code-api-code-db-eu": "4b2de4ed-6b44-48b4-873c-a80ae8c8c8a4",
  "spyshield-eu": "4f5e0a1a-a1f7-4cb8-9af9-6d924b91d973",
};
export const BUCKETS = ["mail-attachments-eu"];
/** Holds only the app and agent releases anyone can download, so it may stay outside the EU. */
const PUBLIC_BUCKETS = ["spyshield-downloads"];
const REGION = "aws:eu-central-1";
/** Serves its pages itself, so it runs near the visitor. Its database is still in the EU. */
const UNPINNED = ["frontends/labs/wrangler.toml"];
/** Not deployed, and still pointing at old databases. Releasing one needs an EU database first. */
export const PARKED = ["aiops-api", "dataops-api", "finops-api", "govops-api", "legacy-monolith-api", "threatops-api"];
/** Working state of one lab or build session, not customer records. */
const SESSION_OBJECTS = ["frontends/labs/wrangler.toml", "services/code-api/wrangler.toml", "frontends/godseye/wrangler.toml"];
const OTHER_STORES = /\b(?:kv_namespaces|queues|vectorize|hyperdrive|pipelines|analytics_engine_datasets|secrets_store_secrets|workflows)\b/;

/** Reads the tables this check needs. Any other way of writing them is an error, not a pass. */
function tables(text) {
  const out = [], unreadable = [];
  let current = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/^((?:[^"'#]|"[^"]*"|'[^']*')*)#.*$/, "$1").trim();
    if (!line) continue;
    const header = /^\[\[?\s*([\w.-]+)\s*\]?\]$/.exec(line);
    if (header) { current = { name: header[1].replace(/^env\.[\w-]+\./, ""), values: {} }; out.push(current); continue; }
    if (/^\[/.test(line) || /^["']?(?:env|d1_databases|r2_buckets|placement|durable_objects)\b/.test(line)) { unreadable.push(line); continue; }
    const pair = /^([\w-]+)\s*=\s*"([^"]*)"$/.exec(line);
    if (pair && current) current.values[pair[1]] = pair[2];
  }
  return { out, unreadable };
}

export function checkConfig(path, text) {
  const problems = [];
  const fail = (message) => problems.push(`${path}: ${message}`);
  const { out, unreadable } = tables(text);
  for (const line of unreadable) fail(`cannot check "${line}": write it as a [table] or [[table]]`);
  let hasDatabase = false;
  for (const { name, values } of out) {
    if (name === "d1_databases") {
      hasDatabase = true;
      const expected = DATABASES[values.database_name];
      if (!values.database_id) fail(`${values.binding ?? "a D1 binding"} has no database_id, so Wrangler would create a database outside the EU`);
      else if (!expected || expected !== values.database_id) fail(`${values.binding ?? "a D1 binding"} does not use one of the EU databases`);
      if (values.preview_database_id && !Object.values(DATABASES).includes(values.preview_database_id)) fail("preview_database_id is not one of the EU databases");
    } else if (name === "r2_buckets") {
      if (PUBLIC_BUCKETS.includes(values.bucket_name)) continue;
      if (!BUCKETS.includes(values.bucket_name) || values.jurisdiction !== "eu") fail(`${values.binding ?? "an R2 binding"} does not use an EU bucket with jurisdiction = "eu"`);
    } else if (/^durable_objects\b/.test(name) && !SESSION_OBJECTS.includes(path)) fail("Durable Objects are not covered by the EU lock: review this store first");
  }
  const stores = text.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).find((l) => OTHER_STORES.test(l.replace(/#.*/, "").replace(/=.*/, "")));
  if (stores) fail(`"${stores.trim()}" is a store with no EU lock here: review it first`);
  const placements = out.filter((t) => t.name === "placement");
  if (placements.some((t) => t.values.region !== REGION)) fail(`placement must be region = "${REGION}"`);
  if (hasDatabase && !placements.length && !UNPINNED.includes(path)) fail(`uses a database but is not pinned to ${REGION}`);
  return problems;
}

export function checkRepository(files, read, active = activeApis) {
  const problems = [];
  for (const name of PARKED) if (active.includes(name)) problems.push(`${name} is parked on an old database but is set to be released`);
  for (const path of files) {
    if (/(?:^|\/)wrangler[^/]*\.jsonc?$/.test(path)) problems.push(`${path}: use wrangler.toml, which this check can read`);
    else if (/(?:^|\/)wrangler[^/]*\.toml$/.test(path) && !PARKED.some((name) => path === `services/${name}/wrangler.toml`)) problems.push(...checkConfig(path, read(path)));
  }
  const hosting = JSON.parse(read("marketing/.openai/hosting.json"));
  if (hosting.d1 || hosting.r2) problems.push("marketing/.openai/hosting.json: the marketing site has no EU store to bind");
  return problems;
}

/** What Cloudflare itself says about each store. Error bodies are left out: these logs are public. */
export async function checkLive(call) {
  const problems = [];
  for (const [name, id] of Object.entries(DATABASES)) {
    const found = await call(`/d1/database/${id}`).catch(() => null);
    if (found?.name !== name || found?.jurisdiction !== "eu") problems.push(`${name}: Cloudflare did not confirm it is locked to the EU`);
  }
  for (const name of BUCKETS) {
    const found = await call(`/r2/buckets/${name}`, { "cf-r2-jurisdiction": "eu" }).catch(() => null);
    if (found?.name !== name) problems.push(`${name}: Cloudflare did not confirm it is locked to the EU`);
  }
  return problems;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const files = execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean);
  const problems = checkRepository(files, (path) => readFileSync(path, "utf8"));
  const live = process.argv.includes("--live");
  if (live) {
    const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = process.env;
    problems.push(...await checkLive(async (path, headers = {}) => {
      for (let attempt = 1; ; attempt++) {
        try {
          const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}${path}`, { headers: { authorization: `Bearer ${token}`, ...headers } });
          const body = await res.json();
          if (res.ok && body.success) return body.result;
          throw new Error(`HTTP ${res.status}`);
        } catch (error) {
          if (attempt === 4) throw error;
          await new Promise((r) => setTimeout(r, 1000 * 2 ** attempt));
        }
      }
    }));
  }
  if (problems.length) {
    console.error("Customer data must stay in the EU. Nothing was released.\n" + problems.map((p) => `  ${p}`).join("\n"));
    process.exit(1);
  }
  console.log(`EU only: every released Worker uses the EU databases and bucket${live ? ", and Cloudflare confirms each is locked to the EU" : ""}.`);
}
