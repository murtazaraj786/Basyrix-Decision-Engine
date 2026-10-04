import { readFileSync, existsSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { TOOLS } from "../src/index";

const root = new URL("../../../plugins/basyrix-shield/", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), "utf8");

/** The ChatGPT plugin package (plugins/basyrix-shield) must keep agreeing with the server. */
describe("plugin package", () => {
  const manifest = JSON.parse(read("plugin.json"));
  const mcp = JSON.parse(read("mcp.json"));

  it("has a valid portable manifest", () => {
    expect(manifest.$schema).toBe("https://agent-plugins.org/schemas/1.0.0/plugin.schema.json");
    expect(manifest.name).toMatch(/^(?!.*(?:--|\.\.))[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/);
    const allowed = ["$schema", "name", "version", "description", "author", "homepage", "repository", "license", "keywords", "extensions"];
    expect(Object.keys(manifest).filter((k) => !allowed.includes(k))).toEqual([]);
  });

  it("points at the production MCP endpoint over streamable HTTP", () => {
    expect(mcp.$schema).toBe("https://agent-plugins.org/schemas/1.0.0/mcp.schema.json");
    const servers = Object.values(mcp.mcpServers) as { type: string; url: string }[];
    expect(servers).toEqual([{ type: "streamable-http", url: "https://spyshield.basyrix.com/mcp" }]);
  });

  it("ships a skill with frontmatter that only names tools the server has", () => {
    const skill = read("skills/hunt-for-spyware/SKILL.md");
    const front = skill.match(/^---\nname: ([a-z0-9-]+)\ndescription: (.+)\n---\n/);
    expect(front?.[1]).toBe("hunt-for-spyware");
    const named = new Set([...skill.matchAll(/`([a-z_]+)`/g)].map((m) => m[1]).filter((n) => n.includes("_") && !["deep_scan", "at_risk"].includes(n)));
    const tools = new Set(TOOLS.map((t) => t.name));
    expect([...named].filter((n) => !tools.has(n))).toEqual([]);
  });

  it("includes its icon", () => {
    expect(existsSync(new URL("assets/icon.png", root))).toBe(true);
  });
});
