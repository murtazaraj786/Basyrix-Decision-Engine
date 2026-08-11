import { describe, expect, it, vi } from "vitest";
import { buildIndicatorTriageQuery, dispatchDeliberation, parseDeliberation, parseVerdict } from "../src/council-client";
import type { DeliberationRecord } from "../../../../services/council-api/src/council";
import type { Indicator } from "../src/store";
import type { Env } from "../src/env";

/**
 * The contract test for the council-api boundary.
 *
 * The fixture below is typed as council-api's own `DeliberationRecord`, which is the entire point:
 * before this, both SecOps consumers read `record.id` and `record.synthesis.answer` -- fields that
 * have never existed -- and every council_reviews.synthesis row persisted NULL for it. The tests
 * mocked the same wrong shape, so nothing caught it. Renaming a field in council-api now fails to
 * compile here rather than quietly filling another column with nulls.
 */
const RECORD: DeliberationRecord = {
  session_id: "sess-1",
  query: "triage this",
  members: [],
  chairman_id: "chairman",
  responses: [],
  rankings: [],
  synthesis: { chairman_id: "chairman", final_answer: "VERDICT: escalate\n\nActive C2, isolate the host.", rationale: "peers agreed" },
  consensus_score: 0.82,
  verifications: [],
  verification_score: 0.9,
  gate_decision: null,
  halted: false,
  created_at: "2026-01-01T00:00:00.000Z",
};

describe("parseDeliberation", () => {
  it("extracts every field this worker consumes from a real DeliberationRecord", () => {
    expect(parseDeliberation(RECORD)).toEqual({
      session_id: "sess-1",
      final_answer: "VERDICT: escalate\n\nActive C2, isolate the host.",
      rationale: "peers agreed",
      consensus_score: 0.82,
      verification_score: 0.9,
      halted: false,
      verdict: "escalate",
    });
  });

  it("yields nulls rather than throwing on a malformed or empty body", () => {
    for (const raw of [null, undefined, {}, { synthesis: null }, "nonsense", 42]) {
      const parsed = parseDeliberation(raw);
      expect(parsed.session_id, JSON.stringify(raw)).toBeNull();
      expect(parsed.final_answer).toBeNull();
      expect(parsed.consensus_score).toBeNull();
      expect(parsed.verdict).toBeNull();
    }
  });

  // The shape this code used to read. If it ever comes back it must yield null, not silently work.
  it("does not accept the legacy {id, synthesis:{answer}} shape", () => {
    const parsed = parseDeliberation({ id: "sess-x", synthesis: { answer: "isolate" }, consensus_score: 0.5 });
    expect(parsed.session_id).toBeNull();
    expect(parsed.final_answer).toBeNull();
    expect(parsed.consensus_score).toBe(0.5); // this one field never was wrong
  });

  it("reports halted only when council-api actually says so", () => {
    expect(parseDeliberation({ ...RECORD, halted: true }).halted).toBe(true);
    expect(parseDeliberation({}).halted).toBe(false);
  });
});

describe("parseVerdict", () => {
  it("reads a well-formed first line, case-insensitively", () => {
    expect(parseVerdict("VERDICT: escalate\n\nrest")).toBe("escalate");
    expect(parseVerdict("verdict:  Contain  \nrest")).toBe("contain");
    expect(parseVerdict("VERDICT: dismiss")).toBe("dismiss");
  });

  it("returns null when there is no verdict line, rather than defaulting to one", () => {
    expect(parseVerdict(null)).toBeNull();
    expect(parseVerdict("")).toBeNull();
    expect(parseVerdict("This host should be monitored closely.")).toBeNull();
    expect(parseVerdict("VERDICT: maybe")).toBeNull();
  });

  // The reason this only ever looks at the first line, and only at an exact form: a verdict word
  // occurring inside ordinary prose must not be mistaken for the chairman's decision.
  it("ignores a verdict word buried in the prose", () => {
    expect(parseVerdict("This does not warrant escalate-level response.")).toBeNull();
    expect(parseVerdict("Summary\nVERDICT: escalate")).toBeNull(); // not the first line
  });
});

describe("buildIndicatorTriageQuery", () => {
  const indicator: Indicator = {
    id: "i-1", value: "evil.example", indicator_type: "domain", threat_level: "high",
    confidence: 0.8, source: "urlhaus", feed_source: "URLhaus", region: "EU",
    first_seen: null, last_seen: "2026-01-01T00:00:00.000Z", ingested_at: null,
  };

  it("carries the fields an analyst needs to judge the indicator", () => {
    const query = buildIndicatorTriageQuery(indicator);
    for (const fragment of ["evil.example", "domain", "high", "urlhaus", "URLhaus", "EU"]) {
      expect(query, fragment).toContain(fragment);
    }
  });

  it("renders missing optional fields as unknown rather than as empty or undefined", () => {
    const query = buildIndicatorTriageQuery({ ...indicator, region: null, last_seen: null });
    expect(query).toContain("Region: unknown");
    expect(query).toContain("Last seen: unknown");
    expect(query).not.toContain("undefined");
  });
});

describe("dispatchDeliberation", () => {
  const env = (overrides: Partial<Env> = {}) => overrides as Pick<Env, "COUNCIL_API" | "COUNCIL_API_URL">;

  it("prefers the service binding over a public fetch", async () => {
    const calls: Request[] = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn();
    try {
      const result = await dispatchDeliberation(
        env({
          COUNCIL_API_URL: "https://council.example.test",
          COUNCIL_API: {
            fetch: async (request: Request) => {
              calls.push(request);
              return new Response(JSON.stringify(RECORD), { status: 200, headers: { "content-type": "application/json" } });
            },
          },
        }),
        { "x-api-key": "k" },
        "triage this"
      );
      expect(result.ok).toBe(true);
      if (result.ok) expect(result.parsed.session_id).toBe("sess-1");
      expect(calls).toHaveLength(1);
      expect(calls[0].headers.get("x-api-key")).toBe("k");
      expect(globalThis.fetch).not.toHaveBeenCalled();
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("reports 501 when neither the binding nor a URL is configured", async () => {
    const result = await dispatchDeliberation(env(), {}, "q");
    expect(result).toMatchObject({ ok: false, status: 501 });
  });

  it("reports 502 when council-api is unreachable or answers non-2xx", async () => {
    const unreachable = await dispatchDeliberation(
      env({ COUNCIL_API: { fetch: async () => { throw new Error("boom"); } } }), {}, "q");
    expect(unreachable).toMatchObject({ ok: false, status: 502 });
    if (!unreachable.ok) expect(unreachable.detail).toContain("boom");

    const rejected = await dispatchDeliberation(
      env({ COUNCIL_API: { fetch: async () => new Response("nope", { status: 403 }) } }), {}, "q");
    expect(rejected).toMatchObject({ ok: false, status: 502 });
    if (!rejected.ok) expect(rejected.detail).toContain("403");
  });
});
