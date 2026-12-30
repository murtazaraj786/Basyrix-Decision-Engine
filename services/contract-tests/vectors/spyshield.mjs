// Golden vectors for Basyrix Shield's pure logic: the production TypeScript in
// services/spyshield-api is run over fixed inputs and the outputs are written to
// rust/spyshield-api/tests/vectors/. The Rust port must reproduce every one exactly.
//
// Everything here is deterministic: the clock is pinned while the TypeScript runs, and nothing is
// fetched. Large outputs (one scan per feed carrying every indicator in the bundled snapshot) are
// stored as a length and an FNV-1a hash over UTF-16 code units; both sides build the same input
// from the snapshot with the recipe in `feedSubmission`.
import { build } from "esbuild";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const NOW_MS = Date.parse("2026-11-14T12:00:00.000Z");

export function fnv(text) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0");
}

/** Runs `work` with `Date.now()` and `new Date()` pinned to NOW_MS. */
async function withPinnedClock(work) {
  const RealDate = globalThis.Date;
  class PinnedDate extends RealDate {
    constructor(...args) {
      if (args.length === 0) super(NOW_MS);
      else super(...args);
    }
    static now() {
      return NOW_MS;
    }
  }
  globalThis.Date = PinnedDate;
  try {
    return await work();
  } finally {
    globalThis.Date = RealDate;
  }
}

async function load(repoRoot, workDir, name, entry) {
  const outfile = join(workDir, `spyshield-${name}.mjs`);
  await build({
    entryPoints: [join(repoRoot, "services", "spyshield-api", "src", entry)],
    outfile, bundle: true, format: "esm", platform: "neutral", target: "es2022", logLevel: "silent",
    loader: { ".json": "json" },
  });
  return import(pathToFileURL(outfile).href);
}

/** A D1 stand-in with no rows that records what was run. */
function recordingDb() {
  const log = [];
  const statement = (sql, binds = []) => ({
    bind: (...values) => statement(sql, values),
    first: async () => null,
    all: async () => ({ results: [] }),
    run: async () => { log.push(sql); return { success: true, meta: { changes: 0 } }; },
  });
  return { log, prepare: (sql) => statement(sql), batch: async () => [] };
}

/** The scan that reports every indicator of one snapshot feed. `variant` 1 upper-cases hosts and
 * hides them one label down, which the matcher must still find. */
export function feedSubmission(feed, index, variant) {
  const platform = index % 2 === 0 ? "ios" : "android";
  const a = {};
  const push = (key, value) => (a[key] ??= []).push(value);
  for (const [type, values] of Object.entries(feed.iocs)) {
    for (const [value] of values) {
      switch (type) {
        case "domain": push("domains", variant ? `Sub.${value.toUpperCase()}.` : value); break;
        case "ipv4": push("ips", value); break;
        case "email": push("emails", variant ? ` ${value.toUpperCase()} ` : value); break;
        case "process": push("processes", { name: value }); break;
        case "file_path": push("file_paths", variant && value.endsWith("/") ? `${value}child/file.bin` : value); break;
        case "file_name": push("file_names", value); break;
        case "sha256": push("file_hashes", variant ? value.toUpperCase() : value); break;
        case "app_id": push("packages", { id: variant ? value.toUpperCase() : value }); break;
        case "cert_sha1": push("packages", { id: "cert.holder", cert_sha1: [value] }); break;
        case "cert_sha256": push("packages", { id: "cert.holder", cert_sha256: [value] }); break;
        case "android_property": push("android_properties", value); break;
        case "url": push("urls", value); break;
        case "profile_id": push("profiles", value); break;
      }
    }
  }
  return { platform, source: "manual", device: platform === "ios" ? { os_version: "26.7.1" } : {}, artifacts: a };
}

const UNICODE = ["", " ", "plain", "MiXeD.Example.COM.", "*.wild.example.org", " \t padded \n", "İstanbul.example", "STRASSE.DE", "ΟΔΥΣΣΕΎΣ", "ǅ", "ﬁle.txt", "😀.example", "a\u0000b", "﻿bom", "ａｂｃ", "K", "DEADbeef 00-11:22 zz", "x.y.", "x.y..", "*.*.a.b", ".", "*."];

export async function spyshieldVectors(repoRoot, workDir) {
  const svc = join(repoRoot, "services", "spyshield-api");
  const [stix, catalog, iocs, detectIoc, detect, validate, malware, entitlements, outbound, store, links] = await Promise.all([
    load(repoRoot, workDir, "stix", "stix.ts"),
    load(repoRoot, workDir, "catalog", "feed-catalog.ts"),
    load(repoRoot, workDir, "iocs", "iocs.ts"),
    load(repoRoot, workDir, "detect-ioc", "detect/ioc.ts"),
    load(repoRoot, workDir, "detect", "detect/index.ts"),
    load(repoRoot, workDir, "validate", "validate.ts"),
    load(repoRoot, workDir, "malware", "malware.ts"),
    load(repoRoot, workDir, "entitlements", "entitlements.ts"),
    load(repoRoot, workDir, "outbound", "outbound.ts"),
    load(repoRoot, workDir, "store", "store.ts"),
    load(repoRoot, workDir, "links", "detect/links.ts"),
  ]);
  const snapshot = JSON.parse(readFileSync(join(svc, "src", "ioc-snapshot.json"), "utf8"));
  const attempt = (work) => { try { return { out: JSON.stringify(work()) }; } catch (error) { return { error: error instanceof Error ? error.message : String(error) }; } };

  // ---- the link pattern in index.ts (not exported): read the literal out of the source.
  const indexSource = readFileSync(join(svc, "src", "index.ts"), "utf8");
  const literal = /const URL_RE = (\/.+\/)([a-z]*);/.exec(indexSource);
  if (!literal) throw new Error("URL_RE not found in services/spyshield-api/src/index.ts");
  const URL_RE = new RegExp(literal[1].slice(1, -1), literal[2]);

  // ---- strings
  const lowerUpper = UNICODE.map((s) => [s, s.toLowerCase(), s.toUpperCase(), s.trim(), s.length]);
  const normalize = [];
  for (const type of stix.IOC_TYPES) for (const input of UNICODE) normalize.push([type, input, stix.normalizeIoc(type, input)]);
  const slug = ["Pegasus", "Hermit (RCS Lab)", "__a__", "", "---", "Ünïcode Name", "a  b\tc", "_", "x_", "İ", "WyrmSpy / DragonEgg", "apk.spynote"].map((s) => [s, detectIoc.slug(s)]);
  const ipv4 = ["1.2.3.4", "255.255.255.255", "256.1.1.1", "1.2.3", "1.2.3.4.5", "01.002.003.004", "1.2.3.4 ", "", "a.b.c.d", "1.2.3.-4", "999.1.1.1", "１.2.3.4", "0.0.0.0", "1.2.3.4\n"].map((s) => [s, detectIoc.isIPv4(s)]);
  const numbers = [0, -0, 1, -1, 1.5, 0.1, 1e21, 1e-7, 123456789012345680000, 1.7976931348623157e308, 5e-324, 0.000001, 100, 255.5, 1e20, 2 ** 53, 4.35, 1 / 3, 15.5, 2000, 1440].map((n) => [JSON.stringify(n), String(n)]);

  // ---- URLs. `host_of` and `webhook_url` go through the WHATWG URL parser, which the Rust
  // Workers call in the runtime; these cases are what the host-side double must also get right.
  const urlInputs = [
    "https://example.com/path", "http://EXAMPLE.com:8080/a?b#c", "example.com/x", "www.example.com", "ftp://files.example.org", "https://user:pw@evil.example/login",
    "http://1.2.3.4/a", "http://[::1]/", "http://xn--80ak6aa92e.com/", "bit.ly/abc", "a.b.c.d.e.example.com", "not a url", "", "http://", "https://exa mple.com",
    "HTTPS://Sub.Weather4Free.com/x", "mailto:someone@example.com", "https://example.com.", "//example.com/x", "http://example.com:99999/", "https://münchen.example/",
  ];
  const hostOf = urlInputs.map((u) => [u, detectIoc.hostOf(u)]);
  const webhookInputs = [
    "https://hooks.example.com/shield", "http://hooks.example.com/", "https://localhost/x", "https://printer.local/", "https://svc.internal/a", "https://10.0.0.5/", "https://127.0.0.1/",
    "https://169.254.1.1/", "https://192.168.1.1/", "https://172.16.0.1/", "https://172.32.0.1/", "https://[::1]/", "https://EXAMPLE.com", "https://example.com/a b?q=1#f", "ftp://example.com",
    "not a url", "", "https://" + "a".repeat(2050) + ".example", 7, null, "https://example.com:443/x", "https://user:pw@example.com/",
  ];
  const webhookUrl = webhookInputs.map((u) => [JSON.stringify(u), outbound.validWebhookUrl(u)]);
  const texts = [
    "Check https://weather4free.com/x and www.example.org, also bit.ly/abc.", "no links here", "visit EXAMPLE.COM/Path?x=1 now", "a@b.co and http://1.2.3.4/a) \"quoted.example.net\"",
    "trailing dot example.com. Next", "<https://in.brackets.example/x>", "https://a.example/x'y http://b.example/z\"w", "x.y", "sub.domain.example.museum/path/to/thing", "ünïcode.example.com/ß",
    "tab\texample.io\nnewline.example.io", "www.", "http://", "double  https://one.example  https://one.example", "a.b.c.d.e.f.g.example", "ws.example.toolongtldxxxxxxxxxxxxxxxxxxxxxx",
    "price is 3.50 or v1.2.3", "-leading.example.com", "CAPS HTTP://UPPER.EXAMPLE/PATH", "x nbsp.example.com sep.example.com", "",
  ];
  const findUrls = texts.map((t) => [t, t.match(URL_RE) ?? []]);
  const linkCases = [urlInputs, ["http://1.2.3.4/a", "https://xn--80ak6aa92e.com/", "https://safe.example@evil.example/", "bit.ly/abc", "a.b.c.d.e.example.com/x", "https://example.com/ok", "t.co/x", "http://a.b.c.d.1.2.3.4/"]]
    .map((urls) => [urls, JSON.stringify(links.linkHeuristics(urls))]);

  // ---- STIX
  const stixCases = [];
  const stixInput = (name, fallback, bundle) => stixCases.push({ name, fallback, bundle: JSON.stringify(bundle), ...attempt(() => stix.parseStixBundle(bundle, fallback)) });
  const ind = (id, pattern) => ({ type: "indicator", id, pattern });
  const mal = (id, name, description) => ({ type: "malware", id, name, ...(description ? { description } : {}) });
  const rel = (source_ref, target_ref, relationship_type = "indicates") => ({ type: "relationship", id: `r-${source_ref}`, relationship_type, source_ref, target_ref });
  stixInput("not a bundle", "F", { nope: true });
  stixInput("null", "F", null);
  stixInput("objects not an array", "F", { objects: {} });
  stixInput("empty", "Fallback", { objects: [] });
  stixInput("null element", "F", { objects: [null] });
  stixInput("primitive elements", "F", { objects: [1, "x", true, []] });
  stixInput("families and relationships", "Fallback", {
    objects: [
      mal("m1", "Alpha"), mal("m2", "", "A Watchware product"), mal("m3", "Gamma", "WATCHWARE"),
      ind("i1", "[domain-name:value='Evil.Example.COM.']"), ind("i2", "[ domain-name:value = '*.wild.example' ]"), ind("i3", "[ipv4-addr:value='1.2.3.4']"),
      ind("i4", "[file:hashes.sha256='AA BB cc']"), ind("i5", "[process:name='it\\'s']"), ind("i6", "[file:path='/private/var/db/x/']"), ind("i7", "[app:id='Com.Example.App']"),
      ind("i8", "[domain-name:value='evil.example.com']"), ind("i9", "[domain-name:value='evil.example.com' AND ipv4-addr:value='1.1.1.1']"), ind("i10", "[unknown:key='x']"),
      ind("i11", "  [email-addr:value='A@B.example']  "), ind("i12", "[url:value='HTTP://X.example/Path']"), ind("i13", "[file:name='']"), ind("i14", "[file:hashes.sha256='zz']"),
      ind("i15", "[android-property:name='ro.x\\\\y']"), ind("i16", "[configuration-profile:id='P.1']"), ind("i17", "[app:cert.sha1='AB:CD']"), ind("i18", "[app:cert.sha256='ef 01']"),
      ind("i19", "[file:name='a\nb']"), ind("i20", "[file:name='tab\\\tq']"), ind("i21", "[Domain-Name:value='upper.example']"), { type: "indicator", id: "i22", pattern: 5 }, { type: "indicator", id: "i23" },
      ind("i1", "[domain-name:value='second.example']"),
      rel("i1", "m2"), rel("i3", "m3"), rel("i4", "missing"), rel("i5", "m1", "related-to"), rel("i8", "m3"), rel("i1", "m3"),
    ],
  });
  stixInput("no malware objects", "Solo", { objects: [ind("a", "[domain-name:value='one.example']"), ind("b", "[domain-name:value='one.example']"), ind("c", "[process:name='proc']")] });
  const bundled = catalog.FEEDS.filter((f) => f.bundled).map((f) => {
    const text = readFileSync(join(svc, "feeds", f.bundled), "utf8");
    const out = JSON.stringify(stix.parseStixBundle(JSON.parse(text), f.name));
    if (out !== JSON.stringify(snapshot.feeds[f.id])) throw new Error(`snapshot is stale for bundled feed ${f.id}: run npm run snapshot`);
    return { id: f.id, file: f.bundled, name: f.name, len: out.length, hash: fnv(out) };
  });

  // ---- catalog
  const yamls = [
    "indicators:\n  -\n    name: New Thing Indicators of Compromise\n    type: github\n    github:\n      owner: someone\n      repo: stuff\n      branch: main\n      path: 2027-01-01_new/New-Thing.stix2\n  -\n    name: \"Quoted\"\n    owner: 'o'\n    repo: r\n    branch: b\n    path: dir/quoted file.STIX2\n",
    "  -\r\n    name: Pegasus\r\n    owner: AmnestyTech\r\n    repo: investigations\r\n    branch: master\r\n    path: 2021-07-18_nso/pegasus.stix2\r\n  -\r\n    name: Dup indicators of compromise\r\n    owner: a\r\n    repo: b\r\n    branch: c\r\n    path: d.stix2\r\n  -\r\n    name: Dup again\r\n    owner: a\r\n    repo: b\r\n    branch: c\r\n    path: d.stix2\r\n",
    "name: only a name\n",
    "",
    "  - \n name:    \n owner: o\n repo: r\n branch: b\n path: p\n - x\n name: 'a\"\n owner: \"o\n repo: r'\n branch:b\n path: Ünï/Ça.stix2  \n",
    "name: a\nowner: o\nrepo: r\nbranch: b\npath: x/\n",
  ];
  const discover = yamls.map((y) => [y, JSON.stringify(catalog.discoverFeeds(y))]);

  // ---- malware parsers
  const sha = (c) => c.repeat(64);
  const bazaarTexts = [
    `# comment\n"2026-01-01 00:00:00","${sha("a")}","m","s","rep","app.apk","apk","application/zip","SpyNote","n/a","1","i","s","t"\n"2026-01-01","${sha("B")}","m","s","r","x.exe","exe","x","Stealer"\n"d","${sha("c")}","m","s","r","f","APK","x","n/a"\n"d","short","m","s","r","f","apk"\n`,
    `"d", "${sha("d")}" ,"m","s","r","a ""quoted"" name","apk","x","Fam, with comma"\r\nplain,${sha("e")},m,s,r,f,apk,x,\r\n\r\n`,
    "",
  ];
  const threatfoxInputs = [
    { 9: [{ ioc_value: "Bad.Example.com.", ioc_type: "domain", malware: "win.stealer", malware_printable: "Stealer", confidence_level: 100 }], 2: [{ ioc_value: "HTTP://Bad.example/x", ioc_type: "url", malware: "apk.spynote", confidence_level: 75 }, { ioc_value: "5.6.7.8:443", ioc_type: "ip:port", confidence_level: 90 }, { ioc_value: "999.6.7.8:443", ioc_type: "ip:port", confidence_level: 90 }], b: [{ ioc_value: sha("A"), ioc_type: "sha256_hash", malware: "apk.x", malware_printable: "", confidence_level: 80 }, { ioc_value: sha("b"), ioc_type: "sha256_hash", malware: "win.x", confidence_level: 80 }, { ioc_value: "low.example", ioc_type: "domain", confidence_level: 74 }, { ioc_value: "none.example", ioc_type: "domain" }, { ioc_value: "", ioc_type: "domain", confidence_level: 100 }, { ioc_value: "bad.example.com", ioc_type: "domain", malware_printable: "Second", confidence_level: 99 }, { ioc_value: "x", ioc_type: "md5_hash", confidence_level: 100 }, null], c: "not a list", d: [] },
    null, [], "text", {}, { a: [{ ioc_value: ".", ioc_type: "domain", confidence_level: 100 }] },
  ];
  const urlhausTexts = ["# header\nhttp://Bad.example/a\n  HTTPS://x.example/B  \nftp://no.example/\nnot a url\n\nhttp://bad.example/a\n", "", "http://one.example\r\nhttp://two.example"];
  const parsers = {
    bazaar: bazaarTexts.map((t) => [t, JSON.stringify(malware.parseMalwareBazaarCsv(t))]),
    threatfox: threatfoxInputs.map((d) => [JSON.stringify(d), JSON.stringify(malware.parseThreatFoxJson(d))]),
    urlhaus: urlhausTexts.map((t) => [t, JSON.stringify(malware.parseUrlhausText(t))]),
  };

  // ---- validation
  const big = "x".repeat(600);
  const bodies = [
    null, 5, "str", [], {}, { platform: "windows" }, { platform: "ios" }, { platform: "android", source: "bugreport", device: "x", artifacts: [] },
    { platform: "ios", source: "nope", device: { model: big, manufacturer: 5, os_version: "17.0.1-" + big, build: "", security_patch: "2026-01-01T00:00:00Z", label: "My phone", extra: "dropped" }, artifacts: { processes: [{ name: "a", path: big }, { name: "" }, { path: "/x" }, "str", null, { name: "b", path: 5 }], shutdown_delays: [{ path: "/private/var/db/x", pid: 12, count: 3 }, { path: "/a", pid: "12", count: 1.5 }, { pid: 1 }, { path: "/b", pid: 1e21, count: -0 }], crashes: [{ process: "imagent", exception: "EXC_BAD_ACCESS", ts: "2026-01-01" }, { process: "" }, { process: "x", exception: big, ts: big }], file_paths: ["/a", "", 5, null, big], file_names: "nope", file_hashes: [], domains: ["a.example"], urls: Array.from({ length: 205 }, (_, i) => `u${i}.example`), emails: ["a@b.example"], ips: ["1.2.3.4"], profiles: ["p"], contacts: ["never stored"], posture: { rooted: true, bootloader_unlocked: "yes", selinux: "Permissive", adb_enabled: false, play_protect: null, lockdown_mode: true, extra: 1 } } },
    { platform: "android", source: "android_app", device: {}, artifacts: { packages: [{ id: "com.example.app", label: "Example", installer: null, system: false, enabled: true, launcher: false, cert_sha1: ["a", "", 5, ...Array(10).fill("c")], cert_sha256: [], apk_sha256: sha("f") + "extra", permissions: ["android.permission.CAMERA"], first_install: "2026-01-01" }, { id: "" }, { label: "no id" }, { id: "b", installer: "com.android.vending", system: "yes" }, { id: "c", installer: 5 }], accessibility_services: ["com.example.app/.Svc"], device_admins: [], notification_listeners: ["x"], android_properties: ["ro.debuggable=1"], posture: 0 } },
    { platform: "android", artifacts: { posture: {} , packages: {} } },
    { platform: "ios", device: null, artifacts: null },
    { platform: "ios", artifacts: { file_paths: ["emoji 😀 path", "é", "\u0000ctl"], domains: ["İstanbul.example", "ａｂｃ.example"] } },
  ];
  const validation = bodies.map((b) => [JSON.stringify(b), JSON.stringify(validate.parseSubmission(b))]);

  return withPinnedClock(async () => {
    const index = await iocs.loadIndex(recordingDb());
    // ---- detection
    const day = (n) => new Date(NOW_MS - n * 86_400_000).toISOString().slice(0, 10);
    const extraFinding = { id: "ioc.malware.urlhaus.malware_download_site", kind: "ioc", severity: "high", confidence: "high", title: "Malware link: Malware download site", detail: "d", feed: "malware.urlhaus", family: "Malware download site", category: "commodity", evidence: [{ type: "url", value: "http://bad.example/a" }], remediation: ["r"], references: ["https://urlhaus.abuse.ch/"] };
    const spyPkg = { id: "com.android.updater.core", label: "System Update", installer: null, launcher: false, permissions: ["android.permission.READ_SMS", "android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION", "android.permission.READ_CONTACTS", "unknown.permission"] };
    const submissions = [
      ["clean ios", { platform: "ios", source: "sysdiagnose", device: { os_version: "26.7.1" }, artifacts: {} }],
      ["clean android", { platform: "android", source: "android_app", device: { security_patch: day(10) }, artifacts: { packages: [{ id: "com.ok", installer: "com.android.vending" }] } }],
      ["pegasus domain and process", { platform: "ios", source: "sysdiagnose", device: { os_version: "26.7.1" }, artifacts: { domains: ["Sub.Weather4Free.com."], processes: [{ name: "bh" }, { name: "roleaccountd", path: "/private/var/db/com.apple.xpc.roleaccountd.staging/roleaccountd" }] } }],
      ["weak only", { platform: "ios", source: "sysdiagnose", device: { os_version: "26.7.1" }, artifacts: { processes: [{ name: "BackupAgent" }], crashes: [{ process: "BackupAgent" }] } }],
      ["ios heuristics", { platform: "ios", source: "sysdiagnose", device: { os_version: "26.7.1" }, artifacts: { shutdown_delays: [{ path: "/private/var/db/hidden/implantd", pid: 5, count: 3 }, { path: "/System/Library/ok" }, { path: "/Users/tool/helper", count: 1 }, { path: "/private/var/tmp/com.apple.fake" }], processes: [{ name: "stray", path: "/private/var/root/stray" }, { name: "fine", path: "/usr/libexec/fine" }, { name: "rel", path: "relative/path" }, { name: "mdworkerd", path: "/Users/x/mdworkerd" }], crashes: [{ process: "IMTranscoderAgent", exception: "EXC_BAD_ACCESS (SIGSEGV)", ts: "2026-11-01 10:00" }, { process: "MessagesBlastDoorService" }, { process: "WhatsApp", exception: "EXC_CRASH" }, { process: "Safari" }] } }],
      ["ios noisy crashes", { platform: "ios", source: "sysdiagnose", device: { os_version: "26.7.1" }, artifacts: { crashes: Array.from({ length: 5 }, () => ({ process: "com.apple.WebKit.WebContent" })) } }],
      ...["12.5.4", "12.5.5", "14.7.1", "15.7.6", "16.5", "16.6.1", "16.7.11", "17.0", "17.0.1", "18.3", "18.4.1", "18.6.1", "26.7", "26.7.1", "27.0", " 18.2 beta", "18", "abc", "", "999999999999999999999.1", "018.03"].map((v) => [`ios exposure ${JSON.stringify(v)}`, { platform: "ios", source: "manual", device: { os_version: v }, artifacts: {} }]),
      ["ios no device", { platform: "ios", source: "manual", artifacts: {} }],
      ["android unverified companion provenance", { platform: "android", source: "android_app", artifacts: { packages: [{ id: "com.samsung.android.testfixture", label: "Galaxy Buds Manager", installer: "com.samsung.android.app.watchmanager", launcher: false, permissions: ["android.permission.READ_CONTACTS"] }] } }],
      ["android companion impersonation", { platform: "android", source: "android_app", artifacts: { packages: [{ id: "com.samsung.android.testfixture", label: "Galaxy Buds Manager", installer: "com.samsung.android.app.watchmanager", launcher: false }], accessibility_services: ["com.samsung.android.testfixture/.Service"], device_admins: ["com.samsung.android.testfixture/.Admin"] } }],
      ["android wearable capabilities",{"platform":"android","source":"android_app","artifacts":{"packages":[{"id":"com.samsung.android.testwatch","label":"Galaxy Watch5 Manager","installer":"com.samsung.android.app.watchmanager","system":false,"launcher":false,"permissions":["android.permission.READ_SMS","android.permission.READ_CALL_LOG","android.permission.RECORD_AUDIO","android.permission.CAMERA","android.permission.ACCESS_FINE_LOCATION"]},{"id":"com.samsung.accessory.zenithmgr","label":"Galaxy Buds2 Pro","installer":"com.samsung.accessory.budsunitemgr","system":false,"launcher":false}],"notification_listeners":["com.samsung.android.testwatch/.Listener","com.samsung.accessory.zenithmgr/.Listener"]}}],
      ["android wearable impersonation active control",{"platform":"android","source":"android_app","artifacts":{"packages":[{"id":"com.samsung.android.testwatch","label":"Galaxy Watch5 Manager","installer":"com.samsung.android.app.watchmanager","system":false,"launcher":false,"permissions":["android.permission.READ_SMS","android.permission.READ_CALL_LOG","android.permission.RECORD_AUDIO","android.permission.CAMERA","android.permission.ACCESS_FINE_LOCATION"],"cert_sha256":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}],"notification_listeners":["com.samsung.android.testwatch"],"accessibility_services":["com.samsung.android.testwatch"],"device_admins":["com.samsung.android.testwatch"]}}],
      ["android profile", { platform: "android", source: "android_app", device: { security_patch: day(400) }, artifacts: { packages: [spyPkg, { id: "com.side.loaded", installer: "com.unknown", permissions: ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_CALL_LOG"] }, { id: "com.wifi.tool", label: "Wi-Fi Sync", installer: null, launcher: false, permissions: ["android.permission.CAMERA"] }, { id: "com.sys.app", system: true, launcher: false }, { id: "com.low", installer: null }], accessibility_services: ["com.android.updater.core/.A11y", "com.side.loaded"], device_admins: ["com.android.updater.core/.Admin"], notification_listeners: ["com.android.updater.core/.Listener", "com.wifi.tool/.L"], processes: [{ name: "payload", path: "/data/local/tmp/payload" }, { name: "ok", path: "/system/bin/ok" }], file_paths: ["/data/local/tmp/dropper.so", "/sdcard/x"], posture: { rooted: true, selinux: "PERMISSIVE", bootloader_unlocked: true, play_protect: false, unknown_sources: true, adb_enabled: true } } }],
      ...[0, 90, 91, 119, 120, 365, 366, 800].map((n) => [`android patch age ${n}`, { platform: "android", source: "android_app", device: { security_patch: day(n) }, artifacts: { posture: { play_protect: null, selinux: "Enforcing" } } }]),
      ["android bad patch", { platform: "android", source: "android_app", device: { security_patch: "not a date" }, artifacts: {} }],
      ["links", { platform: "ios", source: "link", device: { os_version: "26.7.1" }, artifacts: { urls: ["http://1.2.3.4/a", "https://safe.example@evil.example/", "bit.ly/abc", "https://weather4free.com/x", "a.b.c.d.e.example.com", "https://ok.example/"] } }],
      ["adtech only", { platform: "android", source: "android_app", device: { security_patch: day(1) }, artifacts: { domains: Object.values(snapshot.feeds.adfection_adtech.iocs).flat().slice(0, 2).map(([v]) => v) } }],
      ["stalkerware and watchware", { platform: "android", source: "android_app", device: { security_patch: day(1) }, artifacts: { packages: (snapshot.feeds.stalkerware.iocs.app_id ?? []).filter((_, i) => i % 97 === 0).map(([id]) => ({ id, installer: "com.android.vending" })) } }],
      ["cellebrite", { platform: "ios", source: "sysdiagnose", device: { os_version: "26.7.1" }, artifacts: { file_paths: (snapshot.feeds.cellebrite.iocs.file_path ?? []).slice(0, 3).map(([v]) => v), file_names: (snapshot.feeds.cellebrite.iocs.file_name ?? []).slice(0, 2).map(([v]) => v), processes: (snapshot.feeds.cellebrite.iocs.process ?? []).slice(0, 2).map(([v]) => ({ name: v })) } }],
      ["many feeds at once", { platform: "android", source: "bugreport", device: { model: "Pixel 9", label: "Field phone", security_patch: day(200) }, artifacts: { domains: Object.entries(snapshot.feeds).map(([, f]) => f.iocs.domain?.[0]?.[0]).filter(Boolean), ips: Object.entries(snapshot.feeds).map(([, f]) => f.iocs.ipv4?.[0]?.[0]).filter(Boolean), urls: ["https://weather4free.com/a", "http://bad.example/a"], file_hashes: Object.entries(snapshot.feeds).map(([, f]) => f.iocs.sha256?.[0]?.[0]).filter(Boolean) } }, [extraFinding]],
      ["malware only", { platform: "android", source: "android_app", device: { security_patch: day(1) }, artifacts: { urls: ["http://bad.example/a"] } }, [extraFinding]],
    ];
    const detections = submissions.map(([name, submission, extra = []]) => {
      const out = detect.detect(submission, index, extra);
      const text = JSON.stringify(out);
      return {
        name, submission: JSON.stringify(submission), extra: JSON.stringify(extra), out: text,
        plans: ["free", "pro", "enterprise"].map((plan) => JSON.stringify(entitlements.applyPlan(out, plan))),
      };
    });
    const feedScans = [];
    Object.entries(snapshot.feeds).forEach(([id, feed], i) => {
      for (const variant of [0, 1]) {
        const out = detect.detect(feedSubmission(feed, i, variant), index, []);
        const text = JSON.stringify(out);
        const free = JSON.stringify(entitlements.applyPlan(out, "free"));
        feedScans.push({ feed: id, variant, findings: out.findings.map((f) => f.id), verdict: out.verdict, len: text.length, hash: fnv(text), free_len: free.length, free_hash: fnv(free) });
      }
    });

    // ---- plans
    const roleSets = [[], ["spyshield"], ["spyshield_pro"], ["spyshield", "spyshield_pro"], ["customer"], ["tenant_admin"], ["admin"], ["enterprise_customer"], ["shield_atlas"], ["shield_atlas", "spyshield_pro"], ["demo"], ["guest"]];
    const plans = roleSets.map((roles) => [roles, entitlements.planFor(roles)]);

    // ---- outbound
    const scanRecord = (over) => ({ id: "scan_1", tenant_id: "tenant-a", subject: "enrollment:enr_1", platform: "android", source: "android_app", device: { label: "Field phone", model: "Pixel 9" }, result: detect.detect(submissions.find(([n]) => n === "many feeds at once")[1], index, [extraFinding]), verdict: "compromised", score: 100, families: ["Pegasus", "Predator"], country: "GB", enrollment_id: "enr_1", created_at: "2026-11-14T11:00:00.000Z", retro_at: null, ...over });
    const events = [
      [scanRecord({}), "scan"], [scanRecord({}), "retrohunt"], [scanRecord({ verdict: "suspicious", families: [], device: { model: "Pixel 9" } }), "scan"], [scanRecord({ verdict: "suspicious", device: {} }), "retrohunt"],
      [scanRecord({ verdict: "at_risk", result: { verdict: "at_risk", score: 0, findings: [], summary: "s", feeds_version: "v", indicators_checked: 0 } }), "scan"], [scanRecord({ verdict: "weird", device: { label: "" } }), "scan"],
    ].map(([scan, reason]) => ({ scan: JSON.stringify(scan), reason, out: JSON.stringify(outbound.secopsEvent(scan, reason)) }));
    const signatures = [];
    for (const [secret, ts, body] of [["ss_whs_secret", "1763121600", "{\"type\":\"spyshield.test\"}"], ["", "0", ""], ["ключ 😀", "1", "{\"a\":\"é\"}"]]) signatures.push({ secret, ts, body, out: secret ? await outbound.signWebhook(secret, ts, body) : null });

    // ---- schema: every statement, byte for byte, in the order the stores run them.
    const schemaDb = recordingDb();
    await store.ensureSchema(schemaDb);

    return {
      "pure.json": {
        generated_by: "services/contract-tests/vectors/spyshield.mjs from services/spyshield-api (TypeScript)",
        now_ms: NOW_MS,
        snapshot_generated_at: snapshot.generated_at,
        snapshot_total: index.total,
        url_re: { source: URL_RE.source, flags: URL_RE.flags },
        lower_upper: lowerUpper, numbers, normalize, slug, ipv4, host_of: hostOf, webhook_url: webhookUrl, find_urls: findUrls, link_heuristics: linkCases,
        stix: stixCases, bundled, discover, parsers, validation, plans,
        entitlements: JSON.stringify(entitlements.ENTITLEMENTS),
        feeds: JSON.stringify(catalog.FEEDS), free_feed_ids: catalog.FREE_FEED_IDS, mvt_index_url: catalog.MVT_INDEX_URL,
        malware_sources: JSON.stringify(malware.MALWARE_SOURCES),
        feed_summary: JSON.stringify(index.feedSummary()),
        events, signatures,
        schema: { store: schemaDb.log, feed: iocs.FEED_SCHEMA, malware: malware.MALWARE_SCHEMA, family_limits: undefined },
      },
      "detect.json": { generated_by: "services/contract-tests/vectors/spyshield.mjs", now_ms: NOW_MS, detections, feed_scans: feedScans },
    };
  });
}
