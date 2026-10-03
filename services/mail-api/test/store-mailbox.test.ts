import { describe, expect, it } from "vitest";
import { DuplicateMailboxError, createMailbox, isUniqueViolation, resetMailboxSchemaCacheForTests } from "../src/store";

/** Just enough D1 for createMailbox: schema statements succeed, the INSERT runs `onInsert`. */
function fakeDb(onInsert: () => void, failIndexes = false) {
  const statements: string[] = [];
  const db = {
    statements,
    prepare(sql: string) {
      statements.push(sql);
      const stmt = {
        bind: () => stmt,
        async run() {
          if (sql.trimStart().startsWith("INSERT INTO mail_mailbox")) onInsert();
          if (failIndexes && sql.includes("mail_mailbox_backend_")) throw new Error("UNIQUE constraint failed: index build");
          return { meta: { changes: 1 } };
        },
        async all() { return { results: [] }; },
        async first() { return null; },
      };
      return stmt;
    },
  };
  return db as unknown as D1Database & { statements: string[] };
}

const input = {
  tenant_id: "t1",
  address: "support@basyrix.com",
  display_name: "Support",
  kind: "routing" as const,
  backend: "cloudflare",
  provider_id: null,
  status: "provisioning",
  manual_steps: [],
  created_by: "u1",
};

describe("mailbox uniqueness", () => {
  it("recognises D1's unique-constraint error and nothing else", () => {
    expect(isUniqueViolation(new Error("D1_ERROR: UNIQUE constraint failed: mail_mailbox.backend, mail_mailbox.address"))).toBe(true);
    expect(isUniqueViolation(new Error("no such table"))).toBe(false);
    expect(isUniqueViolation("UNIQUE constraint failed")).toBe(false);
  });

  it("turns a concurrent duplicate insert into DuplicateMailboxError, so the route answers 409 not 500", async () => {
    resetMailboxSchemaCacheForTests();
    const db = fakeDb(() => {
      throw new Error("D1_ERROR: UNIQUE constraint failed: mail_mailbox.backend, mail_mailbox.address");
    });
    await expect(createMailbox(db, input)).rejects.toBeInstanceOf(DuplicateMailboxError);
  });

  it("builds the zone-wide indexes -- the address and the upstream rule are unique across tenants", async () => {
    resetMailboxSchemaCacheForTests();
    const db = fakeDb(() => {});
    await createMailbox(db, input);
    expect(db.statements.some((sql) => /UNIQUE INDEX .*mail_mailbox_backend_address ON mail_mailbox \(backend, address\)/.test(sql))).toBe(true);
    expect(db.statements.some((sql) => /mail_mailbox_backend_provider .*WHERE provider_id IS NOT NULL/.test(sql))).toBe(true);
  });

  it("keeps serving if existing duplicates stop the index being built", async () => {
    resetMailboxSchemaCacheForTests();
    const db = fakeDb(() => {}, true);
    const errors: unknown[] = [];
    const original = console.error;
    console.error = (...args: unknown[]) => errors.push(args);
    try {
      await expect(createMailbox(db, input)).resolves.toMatchObject({ address: "support@basyrix.com" });
    } finally {
      console.error = original;
    }
    expect(errors.length).toBe(2);
  });
});
