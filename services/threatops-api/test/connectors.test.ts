import { afterEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env";
import { createAsset, listFindings } from "../src/threat-intel";
import { runGithubSecretScan } from "../src/connectors/github-secret-scan";
import { runPastebinScan } from "../src/connectors/pastebin-scan";
import { runAllConnectors, runConnector, CONNECTORS } from "../src/connectors/registry";
import { classifyText, redactSecret } from "../src/connectors/secret-patterns";
import { FakeD1 } from "./fake-d1";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("secret-patterns", () => {
  it("classifies an AWS access key", () => {
    const result = classifyText("aws_access_key_id = AKIAABCDEFGHIJKLMNOP");
    expect(result?.pattern.id).toBe("aws_access_key_id");
    expect(result?.match).toBe("AKIAABCDEFGHIJKLMNOP");
  });

  it("returns null for text with no recognizable secret", () => {
    expect(classifyText("just a normal readme with no secrets")).toBeNull();
  });

  it("redacts the matched secret to first/last 4 characters", () => {
    const redacted = redactSecret("key: AKIAABCDEFGHIJKLMNOP end", "AKIAABCDEFGHIJKLMNOP");
    expect(redacted).not.toContain("AKIAABCDEFGHIJKLMNOP");
    expect(redacted).toContain("AKIA");
    expect(redacted).toContain("MNOP");
  });
});

describe("runGithubSecretScan", () => {
  it("is a documented no-op when GITHUB_TOKEN is not configured", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database } as Env;
    const summary = await runGithubSecretScan(env, "tenant-a");
    expect(summary.findings_created).toBe(0);
    expect(summary.errors[0]).toMatch(/GITHUB_TOKEN not configured/);
  });

  it("ingests a finding for a code-search hit that our own regex confirms, scoped to github_org assets", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database, GITHUB_TOKEN: "test-token" } as Env;
    await createAsset(db as unknown as D1Database, { tenant_id: "tenant-a", type: "github_org", value: "acme-corp", criticality: "high" });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (String(url).includes("AKIA")) {
          return jsonResponse({
            items: [
              {
                path: "config/deploy.yml",
                html_url: "https://github.com/acme-corp/infra/blob/main/config/deploy.yml",
                repository: { full_name: "acme-corp/infra" },
                text_matches: [{ fragment: "aws_access_key_id: AKIAABCDEFGHIJKLMNOP" }],
              },
            ],
          });
        }
        return jsonResponse({ items: [] });
      })
    );

    const summary = await runGithubSecretScan(env, "tenant-a");
    expect(summary.errors).toHaveLength(0);
    expect(summary.findings_created).toBe(1);

    const findings = await listFindings(db as unknown as D1Database, { tenant_id: "tenant-a" });
    expect(findings).toHaveLength(1);
    expect(findings[0].category).toBe("cloud_credential_leak");
    expect(findings[0].raw_excerpt).not.toContain("AKIAABCDEFGHIJKLMNOP");
    expect(findings[0].recommended_workflow_id).toBe("wf-004");
  });

  it("does not ingest when GitHub's fuzzy match doesn't actually contain a recognizable secret", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database, GITHUB_TOKEN: "test-token" } as Env;
    await createAsset(db as unknown as D1Database, { tenant_id: "tenant-a", type: "github_org", value: "acme-corp", criticality: "high" });

    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          items: [
            {
              path: "docs/example.md",
              html_url: "https://github.com/acme-corp/docs/blob/main/docs/example.md",
              repository: { full_name: "acme-corp/docs" },
              text_matches: [{ fragment: "this mentions AKIA but not as a real key: AKIAEXAMPLE is a placeholder" }],
            },
          ],
        })
      )
    );

    const summary = await runGithubSecretScan(env, "tenant-a");
    // AKIAEXAMPLE is only 11 chars after AKIA, our regex requires 16 -- classifyText should reject it
    expect(summary.findings_created).toBe(0);
  });

  it("continues to the next query when one query fails (best-effort)", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database, GITHUB_TOKEN: "test-token" } as Env;
    await createAsset(db as unknown as D1Database, { tenant_id: "tenant-a", type: "github_org", value: "acme-corp", criticality: "high" });

    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        calls++;
        if (calls === 1) return new Response("rate limited", { status: 403 });
        return jsonResponse({ items: [] });
      })
    );

    const summary = await runGithubSecretScan(env, "tenant-a");
    expect(summary.errors.length).toBeGreaterThan(0);
    expect(summary.queries_run).toBeGreaterThan(0); // later queries still ran
  });
});

describe("runPastebinScan", () => {
  it("requires both a secret-pattern match AND asset correlation before ingesting (two-factor confirmation)", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database } as Env;
    await createAsset(db as unknown as D1Database, { tenant_id: "tenant-a", type: "domain", value: "acme.example", criticality: "high" });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (String(url).includes("/api/search/")) {
          return jsonResponse({ data: [{ id: "abc123" }] });
        }
        if (String(url).includes("/raw/abc123")) {
          return new Response("leaked at acme.example: AKIAABCDEFGHIJKLMNOP", { status: 200 });
        }
        return new Response("not found", { status: 404 });
      })
    );

    const summary = await runPastebinScan(env, "tenant-a");
    expect(summary.findings_created).toBe(1);

    const findings = await listFindings(db as unknown as D1Database, { tenant_id: "tenant-a" });
    expect(findings[0].matched_assets).toHaveLength(1);
  });

  it("does not ingest a paste that matches a secret pattern but does not correlate to any asset", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database } as Env;
    await createAsset(db as unknown as D1Database, { tenant_id: "tenant-a", type: "domain", value: "acme.example", criticality: "high" });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (String(url).includes("/api/search/")) return jsonResponse({ data: [{ id: "xyz789" }] });
        if (String(url).includes("/raw/xyz789")) return new Response("AKIAABCDEFGHIJKLMNOP belongs to some-other-company.example", { status: 200 });
        return new Response("not found", { status: 404 });
      })
    );

    const summary = await runPastebinScan(env, "tenant-a");
    expect(summary.findings_created).toBe(0);
  });

  it("does not double-ingest the same paste id matched by two different assets in one run", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database } as Env;
    await createAsset(db as unknown as D1Database, { tenant_id: "tenant-a", type: "domain", value: "acme.example", criticality: "high" });
    await createAsset(db as unknown as D1Database, { tenant_id: "tenant-a", type: "brand", value: "AcmeCorp", criticality: "high" });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (String(url).includes("/api/search/")) return jsonResponse({ data: [{ id: "dup1" }] });
        if (String(url).includes("/raw/dup1")) return new Response("AcmeCorp leak at acme.example: AKIAABCDEFGHIJKLMNOP", { status: 200 });
        return new Response("not found", { status: 404 });
      })
    );

    const summary = await runPastebinScan(env, "tenant-a");
    expect(summary.findings_created).toBe(1);
  });
});

describe("connector registry", () => {
  it("lists both registered connectors", () => {
    expect(CONNECTORS.map((c) => c.id).sort()).toEqual(["github_secret_scan", "pastebin_scan"]);
  });

  it("runAllConnectors runs every connector and isolates one connector's failure from the others", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database } as Env; // no GITHUB_TOKEN, no paste hits
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ data: [] })));
    const summaries = await runAllConnectors(env, "tenant-a");
    expect(summaries).toHaveLength(2);
    expect(summaries.map((s) => s.connector).sort()).toEqual(["github_secret_scan", "pastebin_scan"]);
  });

  it("runConnector returns null for an unknown connector id", async () => {
    const db = new FakeD1();
    const env = { AUDIT_DB: db as unknown as D1Database } as Env;
    expect(await runConnector("not_a_real_connector", env, "tenant-a")).toBeNull();
  });
});
