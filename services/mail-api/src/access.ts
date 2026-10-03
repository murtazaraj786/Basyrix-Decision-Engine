/**
 * Which mailboxes a caller can open, and what they may do in each.
 *
 * Membership is the authority. Every read and every send resolves the caller's mailboxes here
 * first and then works only inside one of them, so "may this person see this message" is decided
 * once, by this module, rather than re-derived per route.
 *
 * Platform admins are deliberately *not* given everyone's mail. They manage mailboxes and
 * membership, and they can read the unassigned stream -- mail to addresses no mailbox claims, which
 * is operator territory rather than anyone's personal mail. Reading other people's mailboxes is
 * oversight, and oversight is off unless `MAIL_ADMIN_OVERSIGHT=true`: least privilege by default,
 * with a single recorded switch for an organisation whose policy calls for it. Even then it is
 * read-only (an admin who needs to send as a mailbox adds themselves as a member, which is visible
 * on the admin page) and every oversight read is logged.
 */

import type { AuthContext } from "../../shared/auth";
import type { Env } from "./env";
import type { MailboxScope } from "./providers";
import * as store from "./store";

export const UNASSIGNED_ID = "unassigned";

export interface MailboxView {
  /** The mailbox id, or `UNASSIGNED_ID`. */
  id: string;
  /** Null only for the unassigned stream. */
  address: string | null;
  display_name: string;
  can_send: boolean;
  access: "member" | "oversight";
  scope: MailboxScope;
}

export function oversightEnabled(env: Pick<Env, "MAIL_ADMIN_OVERSIGHT">): boolean {
  return (env.MAIL_ADMIN_OVERSIGHT ?? "").trim().toLowerCase() === "true";
}

/** Pure, so the access rules are testable without a database. */
export function buildMailboxViews(input: {
  isAdmin: boolean;
  oversight: boolean;
  memberships: store.MemberMailbox[];
  allMailboxes: store.MailboxRow[];
}): MailboxView[] {
  const views: MailboxView[] = input.memberships.map((mailbox) => ({
    id: mailbox.id,
    address: mailbox.address,
    display_name: mailbox.display_name,
    can_send: mailbox.can_send,
    access: "member",
    scope: { kind: "mailbox", address: mailbox.address },
  }));

  if (input.isAdmin && input.oversight) {
    const mine = new Set(views.map((view) => view.id));
    const readable = new Set<string>(store.READABLE_MAILBOX_STATUSES);
    for (const mailbox of input.allMailboxes) {
      if (mine.has(mailbox.id) || !readable.has(mailbox.status)) continue;
      views.push({
        id: mailbox.id,
        address: mailbox.address,
        display_name: mailbox.display_name,
        can_send: false,
        access: "oversight",
        scope: { kind: "mailbox", address: mailbox.address },
      });
    }
  }

  if (input.isAdmin) {
    views.push({
      id: UNASSIGNED_ID,
      address: null,
      display_name: "Unassigned mail",
      can_send: false,
      access: "member",
      scope: { kind: "unassigned" },
    });
  }
  return views;
}

export async function accessibleMailboxes(env: Env, auth: AuthContext): Promise<MailboxView[]> {
  const isAdmin = auth.roles.includes("admin");
  const oversight = isAdmin && oversightEnabled(env);
  const [memberships, allMailboxes] = await Promise.all([
    store.mailboxesForMember(env.AUTH_DB, auth.subject),
    oversight ? store.listMailboxes(env.AUTH_DB, null) : Promise.resolve([] as store.MailboxRow[]),
  ]);
  return buildMailboxViews({ isAdmin, oversight, memberships, allMailboxes });
}

/** The requested mailbox if the caller can open it, else null. With no request, their first one. */
export function pickMailbox(views: MailboxView[], requested: string | null | undefined): MailboxView | null {
  if (!requested) return views[0] ?? null;
  return views.find((view) => view.id === requested) ?? null;
}

/** The mailbox a local message (draft, sent, failed) belongs to, among those the caller can open. */
export function viewForFromAddress(views: MailboxView[], fromAddress: string, assignedAddresses: Set<string>): MailboxView | null {
  const from = fromAddress.trim().toLowerCase();
  const own = views.find((view) => view.address === from);
  if (own) return own;
  // A local message from an address no mailbox claims (drafts saved before mailboxes existed)
  // belongs to the unassigned stream, which only admins see.
  if (!assignedAddresses.has(from)) return views.find((view) => view.id === UNASSIGNED_ID) ?? null;
  return null;
}

/** The mailbox the caller may send as, for an address. Oversight never sends. */
export function sendableView(views: MailboxView[], fromAddress: string): MailboxView | null {
  const from = fromAddress.trim().toLowerCase();
  return views.find((view) => view.address === from && view.can_send && view.access === "member") ?? null;
}

/** One structured line per oversight read, so it can be alerted on. */
export function logOversight(auth: AuthContext, view: MailboxView, action: string, target?: string): void {
  if (view.access !== "oversight") return;
  console.log(
    JSON.stringify({
      event: "mail.oversight_access",
      subject: auth.subject,
      correlation_id: auth.correlation_id,
      mailbox: view.address,
      action,
      target: target ?? null,
      at: new Date().toISOString(),
    })
  );
}
