import assert from "node:assert/strict";
import { test } from "node:test";
import { BUCKETS, checkConfig, checkLive, checkRepository, DATABASES } from "../ci/eu-only.mjs";

const PATH = "services/new-api/wrangler.toml";
const db = (name = "auth-eu", id = DATABASES["auth-eu"]) => `[[d1_databases]]\nbinding = "AUTH_DB" # sessions\ndatabase_name = "${name}"\ndatabase_id = "${id}"\n`;
const pin = '[placement]\nregion = "aws:eu-central-1"\n';
const bad = (text, pattern, path = PATH) => assert.match(checkConfig(path, text).join("\n"), pattern, text);

test("accepts an EU database, the EU bucket and the pinned region", () => {
  assert.deepEqual(checkConfig(PATH, `name = "x"\n${db()}${pin}[[r2_buckets]]\nbinding = "B"\nbucket_name = "mail-attachments-eu"\njurisdiction = "eu"\n`), []);
  assert.deepEqual(checkConfig("frontends/x/wrangler.toml", 'name = "x"\n# d1_databases and queues in a comment\n[[services]]\nbinding = "A"\nservice = "queues-api"\n'), []);
});

test("refuses databases outside the EU, however they are written", () => {
  bad(db("auth", "5c1204c5-999b-4f07-946c-b0ce2015d439") + pin, /does not use one of the EU databases/);
  bad(db("auth-eu", "5c1204c5-999b-4f07-946c-b0ce2015d439") + pin, /does not use one of the EU databases/);
  bad(db().replace("d1_databases", "env.preview.d1_databases").replace(DATABASES["auth-eu"], "0f79e7d8-421c-4ee3-b6f0-8ac08930b22b") + pin, /EU databases/);
  bad(`[[d1_databases]]\nbinding = "NEW_DB"\n${pin}`, /NEW_DB has no database_id/);
  bad(`[[d1_databases]]\nbinding = "NEW_DB"\n#database_id = "${DATABASES["auth-eu"]}"\n${pin}`, /no database_id/);
  bad('d1_databases = [{ binding = "A", database_id = "x" }]\n', /cannot check/);
  bad('env.preview.d1_databases = [{ binding = "A" }]\n', /cannot check/);
  bad('["d1_databases"]\nbinding = "A"\n', /cannot check/);
});

test("refuses other stores, buckets and regions", () => {
  bad('[[r2_buckets]]\nbinding = "B"\nbucket_name = "mail-attachments"\n', /EU bucket/);
  bad('[[r2_buckets]]\nbinding = "B"\nbucket_name = "mail-attachments-eu"\n', /EU bucket/);
  bad('[[kv_namespaces]]\nbinding = "K"\nid = "1"\n', /no EU lock/);
  bad('[[queues.producers]]\nqueue = "q"\n', /no EU lock/);
  bad('[[durable_objects.bindings]]\nname = "D"\n', /Durable Objects/);
  bad(db(), /not pinned/);
  bad(db() + '[placement]\nmode = "smart"\n', /placement must be/);
  bad(db() + '[placement]\nregion = "aws:us-east-1"\n', /placement must be/);
});

test("refuses releasing a parked service, a JSON config or a marketing database", () => {
  const read = (hosting) => (path) => (path.endsWith("hosting.json") ? hosting : "");
  const none = read('{"d1":null,"r2":null}');
  assert.deepEqual(checkRepository(["services/aiops-api/wrangler.toml"], none, ["mail-api"]), []);
  assert.match(checkRepository([], none, ["aiops-api"]).join(), /parked/);
  assert.match(checkRepository(["services/x/wrangler.jsonc"], none, []).join(), /use wrangler.toml/);
  assert.match(checkRepository([], read('{"d1":"DB","r2":null}'), []).join(), /marketing/);
});

test("the live check needs Cloudflare's own confirmation for every store", async () => {
  const reply = (change = {}) => async (path) => {
    if (path.startsWith("/r2/")) return { name: BUCKETS[0] };
    const [name] = Object.entries(DATABASES).find(([, id]) => path.endsWith(id));
    return { name, jurisdiction: "eu", ...change };
  };
  assert.deepEqual(await checkLive(reply()), []);
  assert.equal((await checkLive(reply({ jurisdiction: null }))).length, 8);
  assert.equal((await checkLive(async () => { throw new Error("secret detail"); })).length, 9);
});
