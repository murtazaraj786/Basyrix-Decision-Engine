/**
 * The browser-side extractors in app/spyshield-web/parsers.js, run under Node against archives
 * built here in the real sysdiagnose / bug-report layouts. Lives in this package so it runs in
 * the same CI job as the API it feeds.
 */
import { gzipSync, deflateRawSync } from "node:zlib";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- plain JS module served as a static asset
import * as P from "../../../app/spyshield-web/parsers.js";

function tar(files: Record<string, string>): Uint8Array {
  const chunks: Buffer[] = [];
  for (const [name, content] of Object.entries(files)) {
    const body = Buffer.from(content);
    const header = Buffer.alloc(512);
    let path = name;
    if (Buffer.byteLength(name) > 100) {
      // GNU long-name record, as macOS/iOS tar produces for deep sysdiagnose paths.
      const ln = Buffer.from(name + "\0");
      const lh = Buffer.alloc(512);
      lh.write("././@LongLink", 0);
      lh.write("0000644\0", 100);
      lh.write(ln.length.toString(8).padStart(11, "0") + "\0", 124);
      lh.write("L", 156);
      lh.write("        ", 148);
      lh.write(checksum(lh), 148);
      chunks.push(lh, pad(ln));
      path = name.slice(0, 99);
    }
    header.write(path, 0);
    header.write("0000644\0", 100);
    header.write(body.length.toString(8).padStart(11, "0") + "\0", 124);
    header.write("0", 156);
    header.write("ustar\0", 257);
    header.write("        ", 148);
    header.write(checksum(header), 148);
    chunks.push(header, pad(body));
  }
  chunks.push(Buffer.alloc(1024));
  return Buffer.concat(chunks);
}
const pad = (b: Buffer) => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);
const checksum = (h: Buffer) => h.reduce((s, x) => s + x, 0).toString(8).padStart(6, "0") + "\0 ";

function zip(files: Record<string, string>): Uint8Array {
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const raw = Buffer.from(content);
    const data = deflateRawSync(raw);
    const n = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(8, 8);
    lh.writeUInt32LE(data.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt32LE(data.length, 20);
    ch.writeUInt32LE(raw.length, 24);
    ch.writeUInt16LE(n.length, 28);
    ch.writeUInt32LE(offset, 42);
    locals.push(lh, n, data);
    central.push(ch, n);
    offset += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(Object.keys(files).length, 8);
  end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

const ROOT = "sysdiagnose_2024.05.01_10-00-00+0100_iPhone-OS_iPhone_21E236";

describe("iOS sysdiagnose extraction", () => {
  it("pulls shutdown delays, processes, crashes and version from a .tar.gz", async () => {
    const archive = gzipSync(
      tar({
        [`${ROOT}/system_logs.logarchive/Extra/shutdown.log`]: [
          "SIGTERM: [1714550000] (\"com.apple.xpc.launchd\")",
          "remaining client pid: 412 (/private/var/db/com.apple.xpc.roleaccountd.staging/rolexd)",
          "remaining client pid: 412 (/private/var/db/com.apple.xpc.roleaccountd.staging/rolexd)",
          "remaining client pid: 88 (/usr/libexec/backboardd)",
        ].join("\n"),
        [`${ROOT}/ps.txt`]: [
          "USER   UID PRSNA   PID  PPID        F  %CPU %MEM PRI NI      VSZ    RSS WCHAN    TT  STAT STARTED      TIME COMMAND",
          "root     0     -     1     0     4004   0.0  0.1  37  0  1234567   4321 -        ??  Ss    9:00AM   0:10.00 /sbin/launchd",
          "mobile 501     -   777     1     4004   0.0  0.1  37  0  1234567   4321 -        ??  Ss    9:00AM   0:00.10 /private/var/tmp/bh",
        ].join("\n"),
        [`${ROOT}/crashes_and_spins/IMTranscoderAgent-2024-05-01-090000.ips`]:
          '{"app_name":"IMTranscoderAgent","timestamp":"2024-05-01 09:00:00.00 +0100","bug_type":"309"}\n{"procName":"IMTranscoderAgent","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"}}',
        [`${ROOT}/logs/SystemVersion/SystemVersion.plist`]:
          "<plist><dict><key>ProductBuildVersion</key><string>21E236</string><key>ProductVersion</key><string>17.4.1</string></dict></plist>",
        [`${ROOT}/${"very/deep/".repeat(12)}unrelated.bin`]: "x".repeat(5000),
      })
    );
    const out = await P.extractSysdiagnose(new File([archive], `${ROOT}.tar.gz`));
    expect(out.platform).toBe("ios");
    expect(out.device.os_version).toBe("17.4.1");
    expect(out.device.build).toBe("21E236");
    expect(out.artifacts.shutdown_delays).toEqual(
      expect.arrayContaining([{ path: "/private/var/db/com.apple.xpc.roleaccountd.staging/rolexd", pid: 412, count: 2 }])
    );
    expect(out.artifacts.processes).toEqual(expect.arrayContaining([{ name: "bh", path: "/private/var/tmp/bh" }]));
    expect(out.artifacts.crashes[0]).toMatchObject({ process: "IMTranscoderAgent", exception: "EXC_BAD_ACCESS (SIGSEGV)" });
  });
});

describe("Android bug report extraction", () => {
  const report = [
    "========================================================",
    "== dumpstate: 2024-05-01 09:00:00",
    "[ro.build.version.security_patch]: [2023-01-05]",
    "[ro.build.version.release]: [13]",
    "[ro.product.model]: [Pixel 7]",
    "[ro.product.manufacturer]: [Google]",
    "[ro.boot.verifiedbootstate]: [orange]",
    "[sys.brand.note]: [1]",
    "------ PROCESSES AND THREADS (ps -A -T) ------",
    "USER           PID  PPID     VSZ    RSS WCHAN            ADDR S NAME",
    "root             1     0 1234567   4321 0                   0 S init",
    "shell         6666     1 1234567   4321 0                   0 S /data/local/tmp/wd/pred.so",
    "------ LOGCAT ------",
    "05-01 09:00:00.000  1000  1000 I Chrome: loading https://weather4free.com/a?b=c",
    "DUMP OF SERVICE package:",
    "Packages:",
    "  Package [com.sys.update.service] (abc123):",
    "    installerPackageName=com.google.android.packageinstaller",
    "    pkgFlags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]",
    "      runtime permissions:",
    "        android.permission.READ_SMS: granted=true",
    "        android.permission.CAMERA: granted=false",
    "  Package [com.android.settings] (def456):",
    "    pkgFlags=[ SYSTEM HAS_CODE ]",
    "DUMP OF SERVICE accessibility:",
    "  Enabled services:{{com.sys.update.service/com.sys.update.service.A11y}}",
    "DUMP OF SERVICE device_policy:",
    "  Enabled Device Admins (User 0, provisioningState: 0):",
    "    com.sys.update.service/.Admin:",
    "DUMP OF SERVICE settings:",
    "  _id:12 name:adb_enabled pkg:android value:1 default:0",
    "  _id:13 name:package_verifier_enable pkg:android value:0",
  ].join("\n");

  it("parses packages, components, properties, processes and hosts from a .zip", async () => {
    const archive = zip({ "version.txt": "2.0", "bugreport-panther-2024-05-01.txt": report });
    const out = await P.extractBugreport(new File([archive], "bugreport.zip"));
    expect(out.device).toMatchObject({ model: "Pixel 7", os_version: "13", security_patch: "2023-01-05" });
    const pkg = out.artifacts.packages.find((p: any) => p.id === "com.sys.update.service");
    expect(pkg).toMatchObject({ installer: "com.google.android.packageinstaller", system: false, permissions: ["android.permission.READ_SMS"] });
    expect(out.artifacts.packages.find((p: any) => p.id === "com.android.settings").system).toBe(true);
    expect(out.artifacts.accessibility_services).toEqual(["com.sys.update.service/com.sys.update.service.A11y"]);
    expect(out.artifacts.device_admins).toEqual(["com.sys.update.service/.Admin"]);
    expect(out.artifacts.android_properties).toContain("sys.brand.note");
    expect(out.artifacts.processes).toEqual(expect.arrayContaining([{ name: "pred.so", path: "/data/local/tmp/wd/pred.so" }]));
    expect(out.artifacts.domains).toContain("weather4free.com");
    expect(out.artifacts.file_paths).toContain("/data/local/tmp/wd/pred.so");
    expect(out.artifacts.posture).toMatchObject({ bootloader_unlocked: true, adb_enabled: true, play_protect: false });
  });

  it("rejects a zip without a bug report", async () => {
    await expect(P.extractBugreport(new File([zip({ "a.txt": "hi" })], "x.zip"))).rejects.toThrow(/bug report/);
  });
});
