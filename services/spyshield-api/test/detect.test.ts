/**
 * Detection against the real bundled snapshot -- every indicator used here comes from the
 * published investigations (Amnesty, Citizen Lab, Kaspersky, ECHAP), not invented fixtures.
 */
import { beforeEach, describe, expect, it } from "vitest";
import { detect, verdictOf } from "../src/detect";
import { applyPlan, planFor } from "../src/entitlements";
import { loadIndex, resetIndexCache, type IocIndex } from "../src/iocs";
import type { ScanSubmission } from "../src/types";
import { SqliteD1 } from "./sqlite-d1";

let index: IocIndex;
beforeEach(async () => {
  resetIndexCache();
  index = await loadIndex(new SqliteD1().asD1());
});

const ios = (artifacts: ScanSubmission["artifacts"], os_version = "26.7.1"): ScanSubmission => ({ platform: "ios", source: "sysdiagnose", device: { os_version }, artifacts });
const android = (artifacts: ScanSubmission["artifacts"], security_patch = new Date().toISOString().slice(0, 10)): ScanSubmission => ({
  platform: "android",
  source: "android_app",
  device: { security_patch },
  artifacts,
});

describe("snapshot", () => {
  it("ships every feed with real indicators", () => {
    expect(index.total).toBeGreaterThan(10_000);
    const ids = index.feedSummary().map((f) => f.id);
    for (const id of ["pegasus", "predator", "kingspawn", "triangulation", "candiru", "stalkerware"]) expect(ids).toContain(id);
  });
});

describe("known spyware (published indicators)", () => {
  it("flags a Pegasus domain and process as compromised", () => {
    const r = detect(ios({ domains: ["weather4free.com"], processes: [{ name: "fservernetd" }] }), index);
    expect(r.verdict).toBe("compromised");
    const f = r.findings.find((x) => x.feed === "pegasus")!;
    expect(f.severity).toBe("critical");
    expect(f.operator).toBe("NSO Group");
    expect(f.evidence.map((e) => e.value)).toEqual(expect.arrayContaining(["weather4free.com", "fservernetd"]));
  });

  it("matches subdomains of an indicator domain", () => {
    const r = detect(ios({ domains: ["cdn.weather4free.com"] }), index);
    expect(r.findings.some((f) => f.feed === "pegasus")).toBe(true);
  });

  it("finds Predator's Android staging directory", () => {
    const r = detect(android({ file_paths: ["/data/local/tmp/wd/pred.so"] }), index);
    expect(r.findings.find((f) => f.feed === "predator")?.family).toBe("Predator");
    expect(r.verdict).toBe("compromised");
  });

  it("finds KingsPawn by a file beneath its directory indicator", () => {
    const r = detect(ios({ file_paths: ["/private/var/db/com.apple.xpc.roleaccountd.staging/PlugIns/fud.appex/Info.plist"] }), index);
    expect(r.findings.find((f) => f.feed === "kingspawn")?.family).toBe("KingsPawn");
  });

  it("treats a name-only collision (Triangulation's BackupAgent) as a lead, not proof", () => {
    const r = detect(ios({ processes: [{ name: "BackupAgent", path: "/System/Library/PrivateFrameworks/MobileBackup.framework/BackupAgent" }] }), index);
    const f = r.findings.find((x) => x.feed === "triangulation")!;
    expect(f.severity).toBe("high");
    expect(f.confidence).toBe("medium");
    expect(r.verdict).toBe("suspicious");
  });

  it("identifies stalkerware by package and by signing certificate", () => {
    const byId = detect(android({ packages: [{ id: "com.apspy.app", installer: null }] }), index);
    expect(byId.findings[0].family).toBe("TheTruthSpy");
    expect(byId.findings[0].category).toBe("stalkerware");
    const byCert = detect(android({ packages: [{ id: "com.renamed.app", cert_sha1: ["31:A6:EC:EC:D9:7C:F3:9B:C4:12:6B:87:45:CD:94:A7:C3:0B:F8:1C"] }] }), index);
    expect(byCert.findings.find((f) => f.family === "TheTruthSpy")).toBeTruthy();
  });

  it("calls watchware a monitoring app, not stalkerware, and never 'compromised'", () => {
    const r = detect(android({ packages: [{ id: "com.kaspersky.safekids", installer: "com.android.vending" }] }), index);
    expect(r.findings[0].category).toBe("monitoring");
    expect(r.verdict).toBe("suspicious");
  });

  it("matches NoviSpy by APK signing cert and the 2023 campaign by system property", () => {
    const r = detect(
      android({
        packages: [{ id: "x.y", cert_sha256: ["3ac97735164824657b683e805133b1274b2dedabf9fdd6aa9aca31089d501e64"] }],
        android_properties: ["sys.brand.note"],
      }),
      index
    );
    expect(r.findings.map((f) => f.feed)).toEqual(expect.arrayContaining(["novispy", "mercenary_android_campaign"]));
  });
});

describe("unknown implants (heuristics)", () => {
  it("flags shutdown.log delays from implant hiding places", () => {
    const r = detect(ios({ shutdown_delays: [{ path: "/private/var/db/com.apple.xpc.xyz/stagerd", count: 3 }, { path: "/usr/libexec/backboardd" }] }), index);
    const f = r.findings.find((x) => x.id === "ios.persistence.shutdown")!;
    expect(f.severity).toBe("high");
    expect(f.evidence).toHaveLength(1); // the system daemon is not evidence
    expect(r.findings.some((x) => x.id === "ios.mimicry")).toBe(true); // "stagerd" mimics a daemon name
    expect(r.verdict).toBe("suspicious");
  });

  it("ignores processes running from Apple's own locations and App Store bundles", () => {
    const r = detect(
      ios({
        processes: [
          { name: "SpringBoard", path: "/System/Library/CoreServices/SpringBoard.app/SpringBoard" },
          { name: "WhatsApp", path: "/private/var/containers/Bundle/Application/ABC/WhatsApp.app/WhatsApp" },
        ],
      }),
      index
    );
    expect(r.verdict).toBe("clean");
  });

  it("flags a crash cluster in the zero-click attack surface", () => {
    const r = detect(
      ios({ crashes: [{ process: "IMTranscoderAgent", exception: "EXC_BAD_ACCESS (SIGSEGV)" }, { process: "MessagesBlastDoorService", exception: "EXC_BAD_ACCESS" }] }),
      index
    );
    expect(r.findings.find((f) => f.id === "ios.exploit_residue")?.severity).toBe("high");
  });

  it("does not flag ordinary WebContent crashes", () => {
    const r = detect(ios({ crashes: [{ process: "com.apple.WebKit.WebContent" }, { process: "com.apple.WebKit.WebContent" }] }), index);
    expect(r.findings.some((f) => f.id === "ios.exploit_residue")).toBe(false);
  });

  it("scores a sideloaded app with a spyware capability profile", () => {
    const r = detect(
      android({
        packages: [
          {
            id: "com.sys.update.service",
            label: "System Update",
            installer: "com.google.android.packageinstaller",
            launcher: false,
            permissions: ["android.permission.READ_SMS", "android.permission.RECORD_AUDIO", "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.CAMERA"],
          },
        ],
        accessibility_services: ["com.sys.update.service/.A11y"],
        device_admins: ["com.sys.update.service/.Admin"],
      }),
      index
    );
    const f = r.findings.find((x) => x.id.startsWith("android.spyware_profile."))!;
    expect(f.severity).toBe("high");
    expect(r.verdict).toBe("suspicious");
  });

  it("reviews unverified passive companion-plugin provenance without declaring spyware", () => {
    for (const label of ["Galaxy Buds Manager", "Galaxy Watch5 Manager"]) {
      const id = "com.samsung.android.testfixture";
      const r = detect(android({ packages: [{ id, label, installer: "com.samsung.android.app.watchmanager", launcher: false, permissions: ["android.permission.READ_CONTACTS"] }] }), index);
      const f = r.findings.find((x) => x.id === "android.hygiene.unverified_install." + id)!;
      expect(f.severity).toBe("low");
      expect(f.title).toContain("Review app installation source");
      expect(f.detail).toContain("not proof of malware");
      expect(r.verdict).toBe("at_risk");
      expect(r.score).toBe(5);
      expect(applyPlan(r, "free").findings.find((x) => x.id === f.id)?.title).toBe(f.title);
    }
  });

  it("does not trust a companion installer or name when active surveillance is reported", () => {
    const id = "com.samsung.android.testfixture";
    const r = detect(android({ packages: [{ id, label: "Galaxy Buds Manager", installer: "com.samsung.android.app.watchmanager", launcher: false }], accessibility_services: [id + "/.Service"], device_admins: [id + "/.Admin"], notification_listeners: [id + "/.Listener"] }), index);
    expect(r.findings.find((f) => f.id === "android.spyware_profile." + id)?.severity).toBe("high");
    expect(r.verdict).toBe("suspicious");
  });

  it("keeps significant passive permission combinations and known hash matches", () => {
    const id = "com.samsung.android.testfixture";
    const pkg = { id, installer: "com.samsung.android.app.watchmanager", launcher: false, permissions: ["android.permission.READ_SMS", "android.permission.RECORD_AUDIO", "android.permission.ACCESS_BACKGROUND_LOCATION"] };
    const r = detect(android({ packages: [pkg] }), index);
    expect(r.findings.find((f) => f.id === "android.hygiene.capability_review." + id)?.severity).toBe("medium");
    expect(r.verdict).toBe("at_risk");
    const withNotifications = detect(android({ packages: [pkg], notification_listeners: [id] }), index);
    expect(withNotifications.findings.find((f) => f.id === "android.hygiene.capability_review." + id)?.severity).toBe("medium");
    expect(withNotifications.score).toBeGreaterThanOrEqual(r.score);
    const known = detect(android({ packages: [{ id, installer: "com.samsung.android.app.watchmanager", launcher: false, apk_sha256: "255869DE85E2A171993FC5EB8A556D873A1B8966E040F6F55926F2FA2D595CC8" }] }), index);
    expect(known.findings.some((f) => f.kind === "ioc")).toBe(true);
  });

  it("reviews unverified wearable-like capabilities without asserting spyware or trusting a publisher", () => {
    const watch = { id: "com.samsung.android.testwatch", label: "Galaxy Watch5 Manager", installer: "com.samsung.android.app.watchmanager", system: false, launcher: false, permissions: ["android.permission.READ_SMS", "android.permission.READ_CALL_LOG", "android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION"] };
    const buds = { id: "com.samsung.accessory.zenithmgr", label: "Galaxy Buds2 Pro", installer: "com.samsung.accessory.budsunitemgr", system: false, launcher: false };
    for (const cert_sha256 of [undefined, ["a".repeat(64)], ["b".repeat(64)]]) {
      const packages = [{ ...watch, cert_sha256 }, { ...buds, cert_sha256 }];
      const r = detect(android({ packages, notification_listeners: packages.map((p) => p.id + "/.Listener") }), index);
      expect(r.verdict).toBe("at_risk");
      expect(r.findings).toHaveLength(2);
      expect(r.score).toBe(30);
      for (const plan of ["free", "pro", "enterprise"] as const) {
        const report = applyPlan(r, plan);
        expect(report.locked_count).toBe(0);
        for (const finding of report.findings) {
          expect(finding.kind).toBe("hygiene");
          expect(finding.severity).toBe("medium");
          expect(finding.title).toContain("Review sensitive app access");
          expect(finding.detail).toContain("do not establish actual monitoring or infection");
          expect(finding.remediation.join(" ")).not.toMatch(/factory.reset|assume.*monitored|restart.*daily|upgrade/i);
        }
      }
    }
    const spoof = detect(android({ packages: [{ ...watch, cert_sha256: ["a".repeat(64)] }], notification_listeners: [watch.id], accessibility_services: [watch.id + "/.Service"], device_admins: [watch.id + "/.Admin"] }), index);
    expect(spoof.verdict).toBe("suspicious");
    expect(spoof.findings.find((x) => x.kind === "heuristic")?.severity).toBe("high");
    expect(applyPlan(spoof, "free").findings[0].title).toContain("Review potentially intrusive app access");
    const known = detect(android({ packages: [{ ...watch, cert_sha256: ["3ac97735164824657b683e805133b1274b2dedabf9fdd6aa9aca31089d501e64"] }], notification_listeners: [watch.id] }), index);
    expect(known.findings.some((x) => x.kind === "ioc" && x.confidence === "high")).toBe(true);
    expect(known.verdict).toBe("compromised");
  });

  it("does not flag the same capabilities on a Play Store app", () => {
    const r = detect(
      android({ packages: [{ id: "com.example.screenreader", installer: "com.android.vending", launcher: true }], accessibility_services: ["com.example.screenreader/.S"] }),
      index
    );
    expect(r.findings.some((f) => f.id.startsWith("android.spyware_profile."))).toBe(false);
  });
});

describe("AdFection (zero-click spyware through targeted ads)", () => {
  it("ships the transcribed Citizen Lab / Confiant feeds", () => {
    const ids = index.feedSummary().map((f) => f.id);
    for (const id of ["adfection_candiru", "adfection_bindecy", "adfection_adtech"]) expect(ids).toContain(id);
  });

  it("treats contact with Candiru's validator and C&C servers as an infection", () => {
    const r = detect(ios({ domains: ["keyadapter.com", "api.fearevolve.com"] }, "26.7.1"), index);
    const f = r.findings.find((x) => x.feed === "adfection_candiru")!;
    expect(f.category).toBe("mercenary");
    expect(f.operator).toBe("Candiru / Integrity Labs");
    expect(r.verdict).toBe("compromised");
  });

  it("matches the Candiru sample hash", () => {
    const r = detect(android({ file_hashes: ["255869DE85E2A171993FC5EB8A556D873A1B8966E040F6F55926F2FA2D595CC8"] }), index);
    expect(r.findings.some((f) => f.feed === "adfection_candiru")).toBe(true);
  });

  it("reports the Discover-Tech ad network as suspicious, never compromised", () => {
    const r = detect(android({ domains: ["ppv2.mtrtb.com", "cookie-sync.xyz"] }), index);
    const f = r.findings.find((x) => x.feed === "adfection_adtech")!;
    expect(f.category).toBe("adtech");
    expect(f.severity).toBe("medium");
    expect(f.title).toContain("ad-targeting network");
    expect(f.remediation?.[0]).toContain("advertising ID");
    expect(r.verdict).toBe("suspicious");
  });

  it("does not match unrelated CloudFront or Azure hosts", () => {
    const r = detect(ios({ domains: ["d111111abcdef8.cloudfront.net", "cloudfront.net", "westeurope.cloudapp.azure.com"] }, "26.7.1"), index);
    expect(r.findings.filter((f) => f.kind === "ioc")).toEqual([]);
  });

  it("ad-network contact plus Candiru infrastructure is still compromised", () => {
    const r = detect(ios({ domains: ["noas.mtrtb.com", "d23625plpxg1yn.cloudfront.net"] }, "26.7.1"), index);
    expect(r.verdict).toBe("compromised");
  });
});

describe("exposure", () => {
  it("names the exploit chains an old iOS is still open to", () => {
    const r = detect(ios({}, "16.5"), index);
    const titles = r.findings.map((f) => f.title).join(" | ");
    expect(titles).toContain("BLASTPASS");
    expect(titles).toContain("Operation Triangulation");
    expect(titles).toContain("Predator");
    expect(titles).not.toContain("FORCEDENTRY"); // fixed in 14.8
    expect(r.verdict).toBe("at_risk");
  });

  it("raises nothing for a current iOS", () => {
    expect(detect(ios({}, "26.7.1"), index).verdict).toBe("clean");
    expect(detect(ios({}, "27.0"), index).verdict).toBe("clean");
  });

  it("flags the 2025-2026 zero-click chains on the branches Apple fixed them", () => {
    const t18 = detect(ios({}, "18.2.1"), index).findings.map((f) => f.title).join(" | ");
    expect(t18).toContain("Graphite iMessage zero-click");
    expect(t18).toContain("Pegasus iMessage zero-click (Serbia)");
    expect(t18).toContain("ImageIO DNG zero-click");
    const t26 = detect(ios({}, "26.7"), index).findings;
    expect(t26.map((f) => f.title)).toEqual(["iOS 26.7 is open to CoreGraphics zero-day (2026)"]);
    expect(t26[0].family).toBeUndefined();
    expect(t26[0].detail).toContain("against targeted individuals");
  });

  it("calls iOS 17 an unsupported branch", () => {
    expect(detect(ios({}, "17.6.1"), index).findings.some((f) => f.id === "ios.exposure.unsupported_branch")).toBe(true);
  });

  it("flags a year-old Android patch level", () => {
    const r = detect(android({}, "2024-01-01"), index);
    expect(r.findings.find((f) => f.id === "android.exposure.patch_age")?.severity).toBe("high");
  });
});

describe("plans", () => {
  it("maps roles to plans", () => {
    expect(planFor(["spyshield"])).toBe("free");
    expect(planFor(["spyshield_pro"])).toBe("pro");
    expect(planFor(["customer"])).toBe("enterprise");
  });

  it("gives Atlas and Shield customers the basic plan, and every business role the enterprise plan", () => {
    expect(planFor(["shield_atlas"])).toBe("free");
    expect(planFor(["shield_atlas", "spyshield_pro"])).toBe("pro");
    for (const role of ["enterprise_customer", "customer", "tenant_admin", "admin"]) expect(planFor([role]), role).toBe("enterprise");
  });

  it("shows Pegasus in full on the free plan", () => {
    const r = applyPlan(detect(ios({ domains: ["weather4free.com"] }), index), "free");
    expect(r.findings[0].locked).toBeUndefined();
    expect(r.findings[0].family).toBe("Pegasus");
  });

  it("locks other families' detail on free but never hides the verdict or safety steps", () => {
    const full = detect(android({ file_paths: ["/data/local/tmp/wd/pred.so"] }), index);
    const free = applyPlan(full, "free");
    expect(free.verdict).toBe("compromised");
    const f = free.findings.find((x) => x.id.startsWith("ioc.predator"))!;
    expect(f.locked).toBe(true);
    expect(f.family).toBeUndefined();
    expect(f.evidence).toEqual([]);
    expect(f.remediation.join(" ")).toContain("accessnow.org");
    expect(free.locked_count).toBeGreaterThan(0);
    expect(verdictOf(free.findings)).toBe(full.verdict);
  });

  it("shows everything on pro", () => {
    const r = applyPlan(detect(android({ file_paths: ["/data/local/tmp/wd/pred.so"] }), index), "pro");
    expect(r.findings.every((f) => !f.locked)).toBe(true);
  });
});

describe("bundled feeds and refresh", () => {
  it("never fetches transcribed feeds and keeps them after a refresh", async () => {
    const { refreshFeeds } = await import("../src/ops");
    const db = new SqliteD1().asD1();
    const urls: string[] = [];
    const fetcher = (async (u: string) => {
      urls.push(String(u));
      return new Response("nope", { status: 404 });
    }) as unknown as typeof fetch;
    const report = await refreshFeeds({ SPYSHIELD_DB: db } as never, fetcher);
    expect(report.failed.map((f) => f.id)).not.toContain("adfection_candiru");
    expect(urls.some((u) => u.includes("citizenlab.ca"))).toBe(false);
    resetIndexCache();
    const after = await loadIndex(db);
    expect(after.feedSummary().find((f) => f.id === "adfection_adtech")?.source).toBe("snapshot");
  });
});
