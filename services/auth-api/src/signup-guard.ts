/**
 * Email-address checks for the two self-service signup routes, added after an unauthorised
 * automated run signed up from one throwaway domain (`pentest-auto-002419.org`, random local parts
 * per account) and came back on 2026-11-19 to probe login and password reset. The per-network
 * budget in index.ts stops one source; these stop one *domain* and one *mailbox* however many
 * networks the run rotates through:
 *
 *  - A blocklist: built-in disposable-mail domains plus SIGNUP_BLOCKED_DOMAINS (an operator-edited
 *    Worker var). Entries match the domain and every subdomain; `*` is a wildcard.
 *  - A deliverability check: the domain must be able to receive mail (MX, or an A/AAAA record as the
 *    RFC 5321 fallback). A domain with no DNS, or one publishing a null MX (RFC 7505), can never
 *    receive the confirmation link, so the account would only ever be a pending row. Fails open on
 *    resolver errors, because the confirmation email is still required before anyone can sign in.
 *  - A mailbox key that folds the aliases one inbox can hide behind (case, `+tag`, and Gmail's
 *    ignored dots), so the same person cannot open accounts as a+1@, a+2@ ...
 *  - The per-domain budget itself is spent in index.ts. Shared webmail providers are exempt from it
 *    (thousands of unrelated people share gmail.com) and rely on the mailbox and network budgets.
 */
import { signupMailbox } from "../../shared/auth/store";

/** Shared consumer mail providers: many unrelated people, so a per-domain cap would be a cap on
 * everyone. Lower-case, exact domain. */
export const SHARED_MAIL_DOMAINS = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.co.uk", "live.com", "live.co.uk",
  "msn.com", "yahoo.com", "yahoo.co.uk", "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com",
  "protonmail.com", "proton.me", "pm.me", "gmx.com", "gmx.de", "gmx.net", "web.de", "mail.com",
  "zoho.com", "yandex.com", "yandex.ru", "fastmail.com", "tutanota.com", "tuta.io", "btinternet.com",
  "sky.com", "virginmedia.com", "talktalk.net", "orange.fr", "free.fr", "comcast.net", "att.net",
  "verizon.net", "qq.com", "163.com", "naver.com",
]);

/** Well-known disposable / throwaway inbox providers. Not exhaustive on purpose: the list that
 * matters operationally is SIGNUP_BLOCKED_DOMAINS, which the owner edits without a code change. */
const DISPOSABLE_DOMAINS = [
  "mailinator.com", "guerrillamail.com", "guerrillamail.net", "sharklasers.com", "10minutemail.com",
  "10minutemail.net", "tempmail.com", "temp-mail.org", "tempmail.dev", "throwawaymail.com", "yopmail.com",
  "yopmail.net", "getnada.com", "nada.email", "trashmail.com", "dispostable.com", "maildrop.cc",
  "mintemail.com", "fakeinbox.com", "mohmal.com", "emailondeck.com", "mailnesia.com", "tempr.email",
  "discard.email", "spamgourmet.com", "burnermail.io", "mail.tm", "mail.gw", "moakt.com", "tmpmail.org",
  "tmpmail.net", "inboxkitten.com", "1secmail.com", "1secmail.net", "1secmail.org",
];

export interface SignupGuardEnv {
  /** Comma-separated extra blocked domains. `evil.org` also blocks `x.evil.org`; `*` is a
   * wildcard (`*pentest-auto*`). */
  SIGNUP_BLOCKED_DOMAINS?: string;
  /** "false" turns off the DNS deliverability check (local development without network). */
  SIGNUP_CHECK_MAIL_DNS?: string;
  /** Overrides for the budgets spent in index.ts. */
  SIGNUP_MAX_PER_DOMAIN_DAY?: string;
  SIGNUP_MAX_PER_DOMAIN_MONTH?: string;
}

export interface ParsedAddress {
  /** What is stored: trimmed and lower-cased. */
  address: string;
  domain: string;
  /** The inbox the address actually delivers to: no `+tag`, and no dots for Gmail. */
  mailbox: string;
  /** True when per-domain limits apply (not a shared webmail provider). */
  domainLimited: boolean;
}

export function parseAddress(raw: string): ParsedAddress {
  const address = raw.trim().toLowerCase();
  const mailbox = signupMailbox(address);
  const domain = mailbox.slice(mailbox.lastIndexOf("@") + 1);
  return { address, domain, mailbox, domainLimited: !SHARED_MAIL_DOMAINS.has(domain) };
}

function patternToRegExp(entry: string): RegExp {
  const escaped = entry.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  // A plain domain matches itself and its subdomains; a wildcard entry matches the whole domain.
  return entry.includes("*") ? new RegExp(`^${escaped}$`) : new RegExp(`(^|\\.)${escaped}$`);
}

export function isBlockedDomain(domain: string, extra?: string): boolean {
  const entries = [...DISPOSABLE_DOMAINS, ...(extra ?? "").split(",")].map((e) => e.trim().toLowerCase()).filter(Boolean);
  return entries.some((entry) => patternToRegExp(entry).test(domain));
}

const DOH_URL = "https://cloudflare-dns.com/dns-query";

type DohAnswer = { type: number; data: string };
async function resolve(domain: string, type: "MX" | "A" | "AAAA"): Promise<{ status: number; answers: DohAnswer[] }> {
  const response = await fetch(`${DOH_URL}?name=${encodeURIComponent(domain)}&type=${type}`, {
    headers: { accept: "application/dns-json" },
    signal: AbortSignal.timeout(3000),
  });
  if (!response.ok) throw new Error(`DoH ${response.status}`);
  const body = (await response.json()) as { Status: number; Answer?: DohAnswer[] };
  return { status: body.Status, answers: body.Answer ?? [] };
}

/** Whether mail sent to this domain could arrive. "unknown" when the resolver could not answer. */
export async function domainAcceptsMail(domain: string): Promise<"yes" | "no" | "unknown"> {
  try {
    const mx = await resolve(domain, "MX");
    if (mx.status === 3) return "no"; // NXDOMAIN
    const records = mx.answers.filter((a) => a.type === 15);
    if (records.length) {
      // RFC 7505 null MX: "0 ." means the domain explicitly accepts no mail.
      const isNull = records.every((r) => /^0\s+\.?$/.test(r.data.trim()));
      return isNull ? "no" : "yes";
    }
    // No MX: RFC 5321 falls back to the address records.
    for (const type of ["A", "AAAA"] as const) {
      const rr = await resolve(domain, type);
      if (rr.answers.some((a) => a.type === (type === "A" ? 1 : 28))) return "yes";
    }
    return "no";
  } catch (error) {
    console.error("signup mail-domain check failed:", error instanceof Error ? error.message : error);
    return "unknown";
  }
}

export function intVar(value: string | undefined, fallback: number): number {
  const n = Number.parseInt(value ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
