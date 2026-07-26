import { describe, expect, it } from "vitest";
import { recordInboundEmail, listInboundEmail } from "../src/inbox";
import { FakeD1 } from "./fake-d1";

describe("recordInboundEmail / listInboundEmail", () => {
  it("records a message and returns it newest-first", async () => {
    const db = new FakeD1() as unknown as D1Database;

    const first = await recordInboundEmail(db, {
      message_id: "<a@mail.example>",
      from_address: "someone@example.com",
      to_address: "support@basyrix.com",
      subject: "Question about pricing",
      raw_size: 1024,
    });
    const second = await recordInboundEmail(db, {
      message_id: null,
      from_address: "other@example.com",
      to_address: "support@basyrix.com",
      subject: null,
      raw_size: 512,
    });

    const listed = await listInboundEmail(db);
    expect(listed.map((r) => r.id)).toEqual([second.id, first.id]);
    expect(listed[1].subject).toBe("Question about pricing");
    expect(listed[0].message_id).toBeNull();
    expect(first.received_at).toBeTruthy();
  });

  it("respects the limit parameter", async () => {
    const db = new FakeD1() as unknown as D1Database;
    for (let i = 0; i < 5; i++) {
      await recordInboundEmail(db, {
        message_id: null,
        from_address: `sender${i}@example.com`,
        to_address: "support@basyrix.com",
        subject: null,
        raw_size: 100,
      });
    }
    const listed = await listInboundEmail(db, 2);
    expect(listed).toHaveLength(2);
  });
});
