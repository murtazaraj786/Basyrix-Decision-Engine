import { describe, expect, it } from "vitest";
import {
  canTransition,
  extractEntities,
  foldAlert,
  matchSituation,
  maxSeverity,
  newSituation,
  normalizeSeverity,
  validateSituation,
  type OperationalSituation,
} from "../src/situations";
import type { DashboardEvent } from "../src/store";

const T0 = new Date("2026-09-15T10:00:00.000Z");

function alert(overrides: Partial<DashboardEvent> = {}): DashboardEvent {
  return {
    event_id: "evt-1",
    timestamp: T0.toISOString(),
    customer_id: "customer-a",
    category: "threat",
    title: "Impossible travel for user",
    severity: "high",
    confidence: 0.8,
    source_systems: ["sentinel"],
    status: "active",
    summary: "Sign-in from two countries within 10 minutes",
    linked_records: { user_principal_name: "Alice@Example.com", ip: "203.0.113.9" },
    ...overrides,
  };
}

describe("extractEntities", () => {
  it("maps the tolerant key spellings onto entity kinds and normalises values", () => {
    const entities = extractEntities({
      UserPrincipalName: "Alice@Example.com",
      "src-ip": "203.0.113.9",
      DeviceName: "LAPTOP-01",
      sha256: "ABCDEF",
      IncidentId: 4711,
      note: "not an entity",
    });
    expect(entities).toEqual([
      { kind: "user", value: "alice@example.com" },
      { kind: "ip", value: "203.0.113.9" },
      { kind: "host", value: "laptop-01" },
      { kind: "hash", value: "abcdef" },
      { kind: "incident", value: "4711" },
    ]);
  });

  it("keeps URL case, expands arrays, dedups, and ignores nested objects", () => {
    const entities = extractEntities({ url: "https://Example.com/A", ips: ["1.1.1.1"], ip: ["1.1.1.1", "2.2.2.2"], user: { name: "x" } });
    expect(entities).toEqual([
      { kind: "url", value: "https://Example.com/A" },
      { kind: "ip", value: "1.1.1.1" },
      { kind: "ip", value: "2.2.2.2" },
    ]);
  });

  it("handles a missing linked_records", () => {
    expect(extractEntities(undefined)).toEqual([]);
    expect(extractEntities(null)).toEqual([]);
  });
});

describe("severity helpers", () => {
  it("normalises unknown severities to low and ranks correctly", () => {
    expect(normalizeSeverity("CRITICAL")).toBe("critical");
    expect(normalizeSeverity("informational")).toBe("low");
    expect(normalizeSeverity(undefined)).toBe("low");
    expect(maxSeverity("medium", "high")).toBe("high");
    expect(maxSeverity("critical", "low")).toBe("critical");
  });
});

describe("matchSituation", () => {
  const opened = newSituation(alert(), "tenant-a", "first", T0, "sit-1");

  it("opens a new situation when nothing is open", () => {
    const match = matchSituation(alert(), [], "tenant-a", { windowHours: 24, now: T0 });
    expect(match.kind).toBe("new");
    expect(match.reason).toContain("user 'alice@example.com'");
  });

  it("recognises an exact duplicate and explains it", () => {
    const later = alert({ event_id: "evt-2", timestamp: "2026-09-15T10:05:00.000Z" });
    const match = matchSituation(later, [opened], "tenant-a", { windowHours: 24, now: T0 });
    expect(match.kind).toBe("duplicate");
    expect(match.reason).toBe("duplicate of evt-1: identical title, sources and entities within 24h");
  });

  it("groups a different alert that shares an entity, naming the entity", () => {
    const related = alert({
      event_id: "evt-3",
      title: "Mailbox forwarding rule created",
      source_systems: ["defender"],
      linked_records: { AccountUpn: "alice@example.com" },
    });
    const match = matchSituation(related, [opened], "tenant-a", { windowHours: 24, now: T0 });
    expect(match.kind).toBe("related");
    expect(match.reason).toBe("shares user 'alice@example.com' with 1 earlier alert within 24h");
  });

  it("does not group on category alone", () => {
    const unrelated = alert({ event_id: "evt-4", title: "Malware on host", linked_records: { host: "SRV-9" } });
    expect(matchSituation(unrelated, [opened], "tenant-a", { windowHours: 24, now: T0 }).kind).toBe("new");
  });

  it("treats the same title with different entities as related only if an entity overlaps, never as a duplicate", () => {
    const sameTitleOtherUser = alert({ event_id: "evt-5", linked_records: { user_principal_name: "bob@example.com" } });
    expect(matchSituation(sameTitleOtherUser, [opened], "tenant-a", { windowHours: 24, now: T0 }).kind).toBe("new");
  });

  it("ignores situations outside the window, closed ones, other customers, and other tenants", () => {
    const stale: OperationalSituation = { ...opened, id: "sit-stale", last_seen: "2026-09-13T09:00:00.000Z" };
    const closed: OperationalSituation = { ...opened, id: "sit-closed", status: "closed" };
    const otherCustomer: OperationalSituation = { ...opened, id: "sit-cust", customer_id: "customer-b" };
    const otherTenant: OperationalSituation = { ...opened, id: "sit-tenant", tenant_id: "tenant-b" };
    const dup = alert({ event_id: "evt-6" });
    expect(matchSituation(dup, [stale, closed, otherCustomer, otherTenant], "tenant-a", { windowHours: 24, now: T0 }).kind).toBe("new");
  });

  it("prefers the most recently active candidate when several match", () => {
    const older: OperationalSituation = { ...opened, id: "sit-older", last_seen: "2026-09-15T08:00:00.000Z" };
    const newer: OperationalSituation = { ...opened, id: "sit-newer", last_seen: "2026-09-15T09:30:00.000Z" };
    const match = matchSituation(alert({ event_id: "evt-7" }), [older, newer], "tenant-a", { windowHours: 24, now: T0 });
    expect(match.kind).toBe("duplicate");
    expect(match.kind === "duplicate" && match.situation.id).toBe("sit-newer");
  });
});

describe("newSituation / foldAlert", () => {
  it("opens with the alert's facts and its id as correlation_id", () => {
    const s = newSituation(alert(), "tenant-a", "because", T0, "sit-x");
    expect(s.correlation_id).toBe("sit-x");
    expect(s.tenant_id).toBe("tenant-a");
    expect(s.alert_ids).toEqual(["evt-1"]);
    expect(s.entities).toEqual([
      { kind: "user", value: "alice@example.com" },
      { kind: "ip", value: "203.0.113.9" },
    ]);
    expect(s.grouping_reasons).toEqual(["opened by evt-1: because"]);
    expect(s.status).toBe("open");
    expect(validateSituation(s)).toEqual([]);
  });

  it("ratchets severity and confidence up, merges entities and sources, and records the reason", () => {
    const s = newSituation(alert({ severity: "medium", confidence: 0.5 }), "tenant-a", "first", T0, "sit-x");
    const related = alert({
      event_id: "evt-2",
      timestamp: "2026-09-15T11:00:00.000Z",
      severity: "critical",
      confidence: 0.9,
      title: "Token replay",
      source_systems: ["defender"],
      linked_records: { upn: "alice@example.com", host: "LAPTOP-01" },
    });
    const folded = foldAlert(s, related, { kind: "related", situation: s, reason: "shares user" }, new Date("2026-09-15T11:00:01.000Z"));
    expect(folded.severity).toBe("critical");
    expect(folded.confidence).toBe(0.9);
    expect(folded.title).toBe("Impossible travel for user");
    expect(folded.source_systems).toEqual(["sentinel", "defender"]);
    expect(folded.entities.map((e) => e.kind)).toEqual(["user", "ip", "host"]);
    expect(folded.alert_ids).toEqual(["evt-1", "evt-2"]);
    expect(folded.duplicate_alert_ids).toEqual([]);
    expect(folded.last_seen).toBe("2026-09-15T11:00:00.000Z");
    expect(folded.grouping_reasons.at(-1)).toBe("grouped evt-2: shares user");
    expect(s.alert_ids).toEqual(["evt-1"]); // input untouched
  });

  it("never lets a low duplicate soften severity, and records the suppression", () => {
    const s = newSituation(alert({ severity: "critical" }), "tenant-a", "first", T0, "sit-x");
    const dup = alert({ event_id: "evt-2", severity: "low", confidence: 0.1 });
    const folded = foldAlert(s, dup, { kind: "duplicate", situation: s, reason: "same" });
    expect(folded.severity).toBe("critical");
    expect(folded.confidence).toBe(0.8);
    expect(folded.duplicate_alert_ids).toEqual(["evt-2"]);
    expect(folded.grouping_reasons.at(-1)).toBe("suppressed evt-2: same");
    expect(validateSituation(folded)).toEqual([]);
  });

  it("is idempotent for a re-ingested alert id", () => {
    const s = newSituation(alert(), "tenant-a", "first", T0, "sit-x");
    expect(foldAlert(s, alert(), { kind: "duplicate", situation: s, reason: "same" })).toBe(s);
  });
});

describe("status transitions", () => {
  it("allows the analyst lifecycle and refuses the rest", () => {
    expect(canTransition("open", "acknowledged")).toBe(true);
    expect(canTransition("open", "closed")).toBe(true);
    expect(canTransition("acknowledged", "closed")).toBe(true);
    expect(canTransition("acknowledged", "open")).toBe(true);
    expect(canTransition("closed", "open")).toBe(true);
    expect(canTransition("closed", "acknowledged")).toBe(false);
    expect(canTransition("open", "open")).toBe(false);
  });
});

describe("validateSituation", () => {
  it("rejects the shapes that would break downstream joins", () => {
    const good = newSituation(alert(), "tenant-a", "r", T0, "sit-x");
    expect(validateSituation({ ...good, correlation_id: "other" })).toContain("correlation_id must equal id");
    expect(validateSituation({ ...good, tenant_id: "" })).toContain("tenant_id must be a non-empty string");
    expect(validateSituation({ ...good, severity: "urgent" })).toContain("severity must be one of low|medium|high|critical");
    expect(validateSituation({ ...good, status: "done" })).toContain("status must be one of open|acknowledged|closed");
    expect(validateSituation({ ...good, confidence: 1.5 })).toContain("confidence must be a number between 0 and 1");
    expect(validateSituation({ ...good, alert_ids: [] })).toContain("alert_ids must contain at least one alert");
    expect(validateSituation({ ...good, duplicate_alert_ids: ["ghost"] })).toContain("duplicate_alert_ids must be a subset of alert_ids");
    expect(validateSituation({ ...good, entities: [{ kind: "planet", value: "x" }] })).toContain("each entity needs a known kind and a non-empty string value");
    expect(validateSituation({ ...good, case_id: 12 })).toContain("case_id must be a string or null");
    expect(validateSituation("nope")).toEqual(["situation must be an object"]);
  });
});
