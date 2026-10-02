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

const ios = (artifacts: ScanSubmission["artifacts"], os_version = "17.6.1"): ScanSubmission => ({ platform: "ios", source: "sysdiagnose", device: { os_version }, artifacts });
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

  it("does not flag the same capabilities on a Play Store app", () => {
    const r = detect(
      android({ packages: [{ id: "com.example.screenreader", installer: "com.android.vending", launcher: true }], accessibility_services: ["com.example.screenreader/.S"] }),
      index
    );
    expect(r.findings.some((f) => f.id.startsWith("android.spyware_profile."))).toBe(false);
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
    expect(detect(ios({}, "18.6"), index).verdict).toBe("clean");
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
