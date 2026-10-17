import { beforeEach, describe, expect, it } from "vitest";
import type { AuthContext } from "../../shared/auth";
import { UNASSIGNED_ID, accessibleMailboxes, buildMailboxViews, pickMailbox, sendableView, viewForFromAddress } from "../src/access";
import type { Env } from "../src/env";
import { CloudflareMailProvider } from "../src/providers/cloudflare";
import * as store from "../src/store";
import { createInboundTables, sqliteD1 } from "./sqlite-d1";

let db: ReturnType<typeof sqliteD1>;
let env: Env;

const auth = (subject: string, roles: string[] = ["mail"]): AuthContext =>
  ({ tenant_id: "t1", roles, subject, correlation_id: "c1", kind: "session" }) as AuthContext;

async function mailbox(address: string, status = "active") {
  const row = await store.createMailbox(db, {
    tenant_id: "t1",
    address,
    display_name: address,
    kind: "routing",
    backend: "cloudflare",
    provider_id: `rule-${address}`,
    status,
    manual_steps: [],
    created_by: "admin",
  });
  return row;
}

function deliver(id: string, to: string, opts: { attachment?: string } = {}) {
  db.raw
    .prepare("INSERT INTO inbound_email (id, from_address, to_address, subject, raw_size, received_at, body_text) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run(id, "sender@example.com", to, `to ${to}`, 10, new Date().toISOString(), "hello");
  if (opts.attachment) {
    db.raw
      .prepare("INSERT INTO inbound_email_attachments (id, email_id, filename, content_type, size, r2_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(opts.attachment, id, "f.pdf", "application/pdf", 1, `k/${opts.attachment}`, new Date().toISOString());
  }
}

beforeEach(() => {
  store.resetMailboxSchemaCacheForTests();
  store.resetSchemaCacheForTests();
  db = sqliteD1();
  createInboundTables(db);
  env = { AUTH_DB: db, MAIL_ATTACHMENTS: { get: async () => ({ body: new ReadableStream() }) } } as unknown as Env;
});

describe("mailbox-scoped reads (real SQL)", () => {
  beforeEach(async () => {
    await mailbox("alice@basyrix.com");
    await mailbox("support@basyrix.com");
    deliver("m-alice", "Alice@Basyrix.com", { attachment: "a-alice" });
    deliver("m-support", "support@basyrix.com");
    deliver("m-stray", "nobody@basyrix.com", { attachment: "a-stray" });
  });

  const alice = { kind: "mailbox", address: "alice@basyrix.com" } as const;

  it("lists a preview from the start of a long body without loading the whole body", async () => {
    db.raw
      .prepare("INSERT INTO inbound_email (id, from_address, to_address, subject, raw_size, received_at, body_text) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run("m-long", "sender@example.com", "alice@basyrix.com", "long", 10, new Date().toISOString(), "Start of the message. " + "x".repeat(20000));
    const list = await new CloudflareMailProvider(env).listMessages(alice, "inbox", 10);
    const long = list.find((m) => m.id === "m-long")!;
    expect(long.preview!.startsWith("Start of the message.")).toBe(true);
    expect(long.preview!.length).toBe(200);
  });

  it("lists only mail delivered to the mailbox, matching the envelope case-insensitively", async () => {
    const provider = new CloudflareMailProvider(env);
    expect((await provider.listMessages(alice, "inbox", 50)).map((m) => m.id)).toEqual(["m-alice"]);
    expect((await provider.listFolders(alice))[0].total).toBe(1);
  });

  it("will not fetch another mailbox's message or attachment by id", async () => {
    const provider = new CloudflareMailProvider(env);
    expect(await provider.getMessage(alice, "m-support")).toBeNull();
    expect(await provider.getAttachment(alice, "m-stray", "a-stray")).toBeNull();
    expect(await provider.getMessage(alice, "m-alice")).not.toBeNull();
    expect(await provider.getAttachment(alice, "m-alice", "a-alice")).not.toBeNull();
  });

  it("routes mail to addresses no mailbox claims into the unassigned stream, and only that", async () => {
    const provider = new CloudflareMailProvider(env);
    const ids = (await provider.listMessages({ kind: "unassigned" }, "inbox", 50)).map((m) => m.id);
    expect(ids).toEqual(["m-stray"]);
  });
});

describe("who can open what", () => {
  it("gives a member their mailboxes, and nothing else", async () => {
    const mine = await mailbox("alice@basyrix.com");
    await mailbox("bob@basyrix.com");
    await store.setMember(db, { mailbox_id: mine.id, user_id: "u-alice", can_send: true, added_by: "admin" });

    const views = await accessibleMailboxes(env, auth("u-alice"));
    expect(views.map((v) => v.address)).toEqual(["alice@basyrix.com"]);
  });

  it("gives an admin the unassigned stream but not other people's mailboxes, by default", async () => {
    await mailbox("alice@basyrix.com");
    const views = await accessibleMailboxes(env, auth("u-admin", ["admin"]));
    expect(views.map((v) => v.id)).toEqual([UNASSIGNED_ID]);
  });

  it("with oversight on, lets an admin read every mailbox -- read-only", async () => {
    await mailbox("alice@basyrix.com");
    const views = await accessibleMailboxes({ ...env, MAIL_ADMIN_OVERSIGHT: "true" }, auth("u-admin", ["admin"]));
    const alice = views.find((v) => v.address === "alice@basyrix.com")!;
    expect(alice.access).toBe("oversight");
    expect(sendableView(views, "alice@basyrix.com")).toBeNull();
  });

  it("hides mailboxes that are still provisioning or failed", async () => {
    const failed = await mailbox("broken@basyrix.com", "failed");
    await store.setMember(db, { mailbox_id: failed.id, user_id: "u1", can_send: true, added_by: "admin" });
    expect(await accessibleMailboxes(env, auth("u1"))).toEqual([]);
  });

  it("takes membership away with the mailbox", async () => {
    const row = await mailbox("alice@basyrix.com");
    await store.setMember(db, { mailbox_id: row.id, user_id: "u-alice", can_send: true, added_by: "admin" });
    await store.deleteMailbox(db, row.id, null);
    expect(await store.listMembers(db, row.id)).toEqual([]);
  });

  it("refuses a request for a mailbox the caller cannot open", () => {
    const views = buildMailboxViews({ isAdmin: false, oversight: false, memberships: [], allMailboxes: [] });
    expect(pickMailbox(views, "mbx-someone-else")).toBeNull();
    expect(pickMailbox(views, undefined)).toBeNull();
  });
});

describe("sending and local folders", () => {
  it("only lets a member with the send right send as a mailbox", async () => {
    const shared = await mailbox("team@basyrix.com");
    await store.setMember(db, { mailbox_id: shared.id, user_id: "reader", can_send: false, added_by: "admin" });
    await store.setMember(db, { mailbox_id: shared.id, user_id: "writer", can_send: true, added_by: "admin" });

    expect(sendableView(await accessibleMailboxes(env, auth("reader")), "team@basyrix.com")).toBeNull();
    expect(sendableView(await accessibleMailboxes(env, auth("writer")), "TEAM@basyrix.com")).not.toBeNull();
    // Not a member at all: no mailbox to send as, whatever From the request names.
    expect(sendableView(await accessibleMailboxes(env, auth("stranger")), "team@basyrix.com")).toBeNull();
  });

  it("files drafts and sent mail under the mailbox they are from", async () => {
    await mailbox("alice@basyrix.com");
    const base = {
      tenant_id: "t1", user_id: "u", provider: "cloudflare", to: ["x@example.com"], cc: [], bcc: [],
      subject: "s", body_html: null, body_text: "b", encryption_mode: "none" as const, sensitivity_label: null,
      envelope: null, conversation_id: null, in_reply_to: null,
    };
    await store.saveMessage(db, { ...base, folder: "draft", from_address: "alice@basyrix.com" });
    await store.saveMessage(db, { ...base, folder: "draft", from_address: "no-reply@basyrix.com" });

    const aliceDrafts = await store.listMessagesInScope(db, { kind: "mailbox", address: "alice@basyrix.com" }, "draft");
    const unassigned = await store.listMessagesInScope(db, { kind: "unassigned" }, "draft");
    expect(aliceDrafts.map((m) => m.from_address)).toEqual(["alice@basyrix.com"]);
    expect(unassigned.map((m) => m.from_address)).toEqual(["no-reply@basyrix.com"]);
  });

  it("puts a legacy draft from an unclaimed address in the unassigned stream, visible to admins only", () => {
    const assigned = new Set(["alice@basyrix.com"]);
    const member = buildMailboxViews({ isAdmin: false, oversight: false, memberships: [], allMailboxes: [] });
    const admin = buildMailboxViews({ isAdmin: true, oversight: false, memberships: [], allMailboxes: [] });
    expect(viewForFromAddress(member, "no-reply@basyrix.com", assigned)).toBeNull();
    expect(viewForFromAddress(admin, "no-reply@basyrix.com", assigned)?.id).toBe(UNASSIGNED_ID);
    // An assigned address the admin is not a member of is not theirs to see.
    expect(viewForFromAddress(admin, "alice@basyrix.com", assigned)).toBeNull();
  });
});

describe("one address, one mailbox", () => {
  it("refuses the same address on another tenant and another backend", async () => {
    await mailbox("alice@basyrix.com");
    await expect(
      store.createMailbox(db, {
        tenant_id: "t2", address: "alice@basyrix.com", display_name: "x", kind: "user", backend: "graph",
        provider_id: null, status: "active", manual_steps: [], created_by: "admin",
      })
    ).rejects.toBeInstanceOf(store.DuplicateMailboxError);
  });

  it("grants nothing for an address two rows claim, even where duplicates predate the index", async () => {
    const a = await mailbox("alice@basyrix.com");
    // Simulate a deployment whose existing duplicates stopped the unique indexes being built.
    db.raw.exec("DROP INDEX mail_mailbox_address_global; DROP INDEX mail_mailbox_backend_address; DROP INDEX mail_mailbox_address;");
    db.raw
      .prepare("INSERT INTO mail_mailbox (id, tenant_id, address, display_name, kind, backend, status, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)")
      .run("mbx-dup", "t2", "alice@basyrix.com", "dup", "user", "graph", "active", "admin", "2026-01-01", "2026-01-01");
    await store.setMember(db, { mailbox_id: a.id, user_id: "u-alice", can_send: true, added_by: "admin" });
    expect(await accessibleMailboxes(env, auth("u-alice"))).toEqual([]);
  });
});

describe("scoped queries use their indexes", () => {
  const plan = (sql: string, ...params: unknown[]) =>
    (db.raw.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...(params as never[])) as { detail: string }[]).map((r) => r.detail).join(" | ");

  it("finds a mailbox's inbound mail by index, not by scanning all mail", async () => {
    await mailbox("alice@basyrix.com");
    const detail = plan("SELECT e.id FROM inbound_email e WHERE lower(e.to_address) = ? ORDER BY e.rowid DESC LIMIT 10", "alice@basyrix.com");
    expect(detail).toMatch(/USING INDEX inbound_email_to_lower/);
  });

  it("finds a mailbox's drafts and sent mail by index", async () => {
    await store.countMessagesInScope(db, { kind: "mailbox", address: "alice@basyrix.com" }); // creates the schema
    const detail = plan("SELECT * FROM mail_message WHERE lower(from_address) = ? AND folder = ? ORDER BY rowid DESC LIMIT 10", "a@b.c", "draft");
    expect(detail).toMatch(/USING INDEX mail_message_from_folder/);
  });

  it("counts a mailbox's local folders in one query", async () => {
    await mailbox("alice@basyrix.com");
    const base = {
      tenant_id: "t1", user_id: "u", provider: "cloudflare", to: ["x@example.com"], cc: [], bcc: [],
      subject: "s", body_html: null, body_text: "b", encryption_mode: "none" as const, sensitivity_label: null,
      envelope: null, conversation_id: null, in_reply_to: null, from_address: "alice@basyrix.com",
    };
    await store.saveMessage(db, { ...base, folder: "draft" });
    await store.saveMessage(db, { ...base, folder: "draft" });
    await store.saveMessage(db, { ...base, folder: "sent" });
    expect(await store.countMessagesInScope(db, { kind: "mailbox", address: "alice@basyrix.com" })).toEqual({ draft: 2, sent: 1 });
  });
});

describe("sender display (header From over the bounce envelope)", () => {
  const alice = { kind: "mailbox", address: "alice@basyrix.com" } as const;

  beforeEach(async () => {
    await mailbox("alice@basyrix.com");
  });

  it("shows the header From, a decoded subject, and the delivering domain when it differs", async () => {
    db.raw
      .prepare(
        "INSERT INTO inbound_email (id, from_address, header_from_address, header_from_name, to_address, subject, raw_size, received_at, body_text) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
      )
      .run("m-1", "bounces+1-ab=alice=basyrix.com@em7846.sendgrid.net", "noreply@x.ai", "SpaceXAI", "alice@basyrix.com", "=?UTF-8?Q?Your_code=C2=A0is_989-590?=", 10, new Date().toISOString(), "hi");
    const provider = new CloudflareMailProvider(env);
    const [listed] = await provider.listMessages(alice, "inbox", 10);
    expect(listed.from_address).toBe("noreply@x.ai");
    expect(listed.from_name).toBe("SpaceXAI");
    expect(listed.subject).toBe("Your code\u00a0is 989-590");
    expect(listed.via_domain).toBe("em7846.sendgrid.net");
    const detail = await provider.getMessage(alice, "m-1");
    expect(detail?.from_address).toBe("noreply@x.ai");
    expect(detail?.via_domain).toBe("em7846.sendgrid.net");
  });

  it("does not add a via hint for the sender's own subdomain", async () => {
    db.raw
      .prepare("INSERT INTO inbound_email (id, from_address, header_from_address, header_from_name, to_address, subject, raw_size, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run("m-2", "bounces+1=alice=basyrix.com@em7846.x.ai", "noreply@x.ai", null, "alice@basyrix.com", "Code", 10, new Date().toISOString());
    const [listed] = await new CloudflareMailProvider(env).listMessages(alice, "inbox", 10);
    expect(listed.via_domain).toBeNull();
    expect(listed.from_name).toBeNull();
  });

  it("falls back to the envelope sender for mail recorded before the header was kept", async () => {
    deliver("m-old", "alice@basyrix.com");
    const [listed] = await new CloudflareMailProvider(env).listMessages(alice, "inbox", 10);
    expect(listed.from_address).toBe("sender@example.com");
    expect(listed.via_domain).toBeNull();
  });

  it("names the sending domain for an old row whose envelope is a bounce address", async () => {
    for (const [id, envelope] of [
      ["m-xai", "bounces+48456360-58d5-alice=basyrix.com@em7846.x.ai"],
      ["m-apple", "n_i_bounces@insideapple.apple.com"],
    ]) {
      db.raw.prepare(
        "INSERT INTO inbound_email (id, from_address, to_address, subject, raw_size, received_at) VALUES (?, ?, ?, ?, ?, ?)"
      ).run(id, envelope, "alice@basyrix.com", "s", 1, "2026-10-16T00:00:00Z");
    }
    const list = await new CloudflareMailProvider(env).listMessages(alice, "inbox", 10);
    const byId = Object.fromEntries(list.map((m) => [m.id, m]));
    expect(byId["m-xai"].from_name).toBe("x.ai");
    expect(byId["m-apple"].from_name).toBe("insideapple.apple.com");
    expect(byId["m-xai"].from_address).toBe("bounces+48456360-58d5-alice=basyrix.com@em7846.x.ai");
  });

  it("still lists mail before auth-api has added the header columns", async () => {
    db.raw.exec("ALTER TABLE inbound_email DROP COLUMN header_from_name; ALTER TABLE inbound_email DROP COLUMN header_from_address;");
    deliver("m-legacy", "alice@basyrix.com");
    const list = await new CloudflareMailProvider(env).listMessages(alice, "inbox", 10);
    expect(list.map((m) => m.id)).toEqual(["m-legacy"]);
    expect(list[0].from_address).toBe("sender@example.com");
  });
});

