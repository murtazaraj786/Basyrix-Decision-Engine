import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { WIDGET_HTML } from "../src/widget.generated";

/**
 * The widget only ever runs inside ChatGPT's sandboxed frame, so a syntax error in its inline
 * module (easy to introduce: parsers.js is spliced in by a build step) would ship silently and
 * surface only as a blank card in front of someone who thinks their phone is compromised.
 */
describe("ChatGPT scanner widget", () => {
  const script = WIDGET_HTML.match(/<script type="module">([\s\S]*)<\/script>/)?.[1] ?? "";

  it("has exactly one inline module script, containing the on-device parser", () => {
    expect(WIDGET_HTML.match(/<script/g)).toHaveLength(1);
    expect(script).toContain("export async function extractSysdiagnose");
    expect(script).toContain('request("tools/call", { name: "submit_device_scan"');
  });

  it("parses as an ES module", () => {
    const dir = mkdtempSync(join(tmpdir(), "shield-widget-"));
    const file = join(dir, "widget.mjs");
    writeFileSync(file, script);
    expect(() => execFileSync(process.execPath, ["--check", file], { stdio: "pipe" })).not.toThrow();
  });

  it("loads nothing from the network", () => {
    expect(WIDGET_HTML).not.toMatch(/<(script|link|img|iframe)[^>]+(src|href)=["']https?:/i);
    expect(script).not.toMatch(/\bfetch\(|XMLHttpRequest|WebSocket|import\(/);
  });

  it("is the current build of the template and parser", () => {
    const template = readFileSync(new URL("../widget/scan-device-file.html", import.meta.url), "utf8");
    const parsers = readFileSync(new URL("../../../app/spyshield-web/parsers.js", import.meta.url), "utf8");
    expect(WIDGET_HTML).toBe(template.replace("/*__SHIELD_PARSERS__*/", () => parsers));
  });
});
