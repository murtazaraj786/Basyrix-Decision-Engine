import { describe, expect, it } from "vitest";
import { applyFixes, scanDockerfile, scanRepo, scanWorkflow, triggers } from "../src/pipeline";

const SHA = "a".repeat(40);
const wf = (text: string) => ({ path: ".github/workflows/ci.yml", text });
const rules = (text: string, pub = false) => scanWorkflow(wf(text), pub).map((f) => `${f.rule}:${f.line}:${f.severity}`);
const SAFE = `on: pull_request\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@${SHA} # v4\n      - run: npm test\n`;

describe("workflow rules", () => {
  it("passes a workflow that is pinned and limited", () => expect(rules(SAFE)).toEqual([]));
  it("reads all three trigger forms", () => {
    expect([...triggers(["on: push"])]).toEqual(["push"]);
    expect([...triggers(["on: [push, pull_request]"])]).toEqual(["push", "pull_request"]);
    expect([...triggers(["on:", "  push:", "    branches: [main]", "  issues:", "jobs:"])]).toEqual(["push", "issues"]);
    expect([...triggers(["on:", "- push", "- issues", "jobs:"])]).toEqual(["push", "issues"]);
  });
  it("flags third-party actions above GitHub's own", () => {
    expect(rules(SAFE.replace(`@${SHA} # v4`, "@v4"))).toEqual(["unpinned-action:8:medium"]);
    expect(rules(SAFE.replace(`actions/checkout@${SHA}`, "acme/deploy@main"))).toEqual(["unpinned-action:8:high"]);
  });
  it("ignores local actions, comments and text that only looks like uses: inside a script", () => {
    expect(rules(SAFE + "      - uses: ./local\n      # - uses: acme/x@v1\n      - run: |\n          uses: acme/x@v1\n")).toEqual([]);
  });
  it("finds outside input in inline and block scripts, but not in env", () => {
    const bad = SAFE.replace("npm test", 'echo "${{ github.event.pull_request.title }}"');
    expect(rules(bad)).toEqual(["script-injection:9:high"]);
    const block = SAFE.replace("- run: npm test", "- run: |\n          echo hi\n          echo ${{ github.head_ref }}\n        env:\n          T: ${{ github.event.issue.title }}");
    expect(rules(block)).toEqual(["script-injection:11:high"]);
  });
  it("treats pull_request_target checking out the contributor's code as critical", () => {
    const bad = SAFE.replace("on: pull_request", "on: pull_request_target").replace("# v4", "\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}");
    expect(rules(bad)).toContain("untrusted-checkout:10:critical");
    expect(rules(bad.replace("pull_request_target", "pull_request"))).toEqual([]);
  });
  it("covers permissions, secrets, runners and downloads", () => {
    expect(rules(SAFE.replace("permissions:\n  contents: read", "permissions: write-all"))).toEqual(["write-all:2:high"]);
    expect(rules(SAFE.replace("permissions:\n  contents: read\n", ""))).toEqual(["missing-permissions:2:medium"]);
    expect(rules(SAFE.replace("ubuntu-latest", "[self-hosted, linux]"), true)).toEqual(["self-hosted-pr:6:critical"]);
    expect(rules(SAFE.replace("npm test", "curl -fsSL https://x.sh | sudo bash"))).toEqual(["curl-pipe-shell:9:medium"]);
    expect(rules(SAFE + "        env:\n          K: ${{ secrets.AWS_SECRET_ACCESS_KEY }}\n")).toEqual(["static-cloud-credential:11:medium"]);
    expect(rules(SAFE + "        env:\n          K: ghp_" + "x".repeat(36) + "\n")).toEqual(["hardcoded-secret:11:critical"]);
  });
  it("accepts permissions set on every job", () => {
    expect(rules(SAFE.replace("permissions:\n  contents: read\n", "").replace("    steps:", "    permissions:\n      contents: read\n    steps:"))).toEqual([]);
  });
  it("never puts the secret in the finding", () => {
    const secret = "ghp_" + "x".repeat(36);
    expect(JSON.stringify(scanWorkflow(wf(SAFE + "# x\n      - run: echo " + secret), false))).not.toContain(secret);
  });
});

describe("repository result", () => {
  const facts = { paths: [".github/dependabot.yml"], branch: "main", is_default: true, branch_protected: true, public: false };
  it("fails on high, passes when clean, and says when there is no pipeline", () => {
    expect(scanRepo([wf(SAFE + "      - uses: github/codeql-action/analyze@" + SHA + "\n")], facts)).toMatchObject({ status: "pass", score: 100 });
    expect(scanRepo([wf(SAFE)], { ...facts, branch_protected: false }).status).toBe("fail");
    expect(scanRepo([], facts).status).toBe("none");
  });
  it("checks Dockerfiles without flagging a later stage that reuses an earlier one", () => {
    const r = scanDockerfile({ path: "Dockerfile", text: "FROM node:22 AS build\nRUN x\nFROM build\nUSER node\n" });
    expect(r.map((f) => `${f.rule}:${f.line}`)).toEqual(["base-image:1"]);
  });
});

describe("fixes", () => {
  const resolve = async (repo: string) => (repo === "gone/away" ? null : SHA);
  it("pins, limits permissions, keeps comments and line endings, and settles after one run", async () => {
    const text = 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: "actions/checkout@v4" # get code\n      - uses: gone/away@v1\n      - run: |\n          uses: acme/x@v1\n'.replace(/\n/g, "\r\n");
    const r = await applyFixes(wf(text), resolve);
    expect(r).toMatchObject({ pinned: 1, permissions: true, unresolved: ["gone/away@v1"] });
    expect(r.text).toContain(`uses: "actions/checkout@${SHA}" # v4 get code\r\n`);
    expect(r.text).toContain("permissions:\r\n  contents: read\r\n\r\njobs:");
    expect(r.text.replace(/\r\n/g, "")).not.toContain("\n");
    expect((await applyFixes(wf(r.text), resolve)).text).toBe(r.text);
  });
});
