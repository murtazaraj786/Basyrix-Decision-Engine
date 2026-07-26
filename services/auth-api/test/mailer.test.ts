import { describe, expect, it } from "vitest";
import { sendPasswordResetEmail, type EmailBinding } from "../src/mailer";

function fakeEmail(behavior: "ok" | "throw" = "ok"): EmailBinding & { calls: Array<Record<string, unknown>> } {
  const calls: Array<Record<string, unknown>> = [];
  return {
    calls,
    async send(message) {
      calls.push(message);
      if (behavior === "throw") throw new Error("recipient not a verified destination address");
      return { messageId: "msg-1" };
    },
  };
}

describe("sendPasswordResetEmail", () => {
  it("reports not-sent without throwing when no EMAIL binding is configured", async () => {
    const result = await sendPasswordResetEmail({}, { to: "user@example.com", token: "bxr_abc", ttlSeconds: 1800 });
    expect(result).toEqual({ sent: false, reason: "EMAIL binding not configured" });
  });

  it("sends with the expected envelope and a working reset link", async () => {
    const email = fakeEmail();
    const result = await sendPasswordResetEmail(
      { EMAIL: email, EMAIL_FROM: "no-reply@basyrix.com", APP_BASE_URL: "https://secops.basyrix.com" },
      { to: "user@example.com", token: "bxr_abc123", ttlSeconds: 1800 }
    );

    expect(result).toEqual({ sent: true });
    expect(email.calls).toHaveLength(1);
    const message = email.calls[0];
    expect(message.from).toBe("no-reply@basyrix.com");
    expect(message.to).toBe("user@example.com");
    expect(message.subject).toContain("Basyrix");

    const link = "https://secops.basyrix.com/login?reset_token=bxr_abc123&email=user%40example.com";
    expect(message.text as string).toContain(link);
    expect(message.html as string).toContain(link);
    expect(message.text as string).toContain("30 minutes");
  });

  it("falls back to default from-address and base URL when unset", async () => {
    const email = fakeEmail();
    await sendPasswordResetEmail({ EMAIL: email }, { to: "user@example.com", token: "bxr_x", ttlSeconds: 900 });
    const message = email.calls[0];
    expect(message.from).toBe("no-reply@basyrix.com");
    expect(message.text as string).toContain("https://secops.basyrix.com/login?reset_token=bxr_x");
    expect(message.text as string).toContain("15 minutes");
  });

  it("never throws when the send itself fails -- delivery failure must not leak account existence", async () => {
    const email = fakeEmail("throw");
    const result = await sendPasswordResetEmail({ EMAIL: email }, { to: "user@example.com", token: "bxr_x", ttlSeconds: 1800 });
    expect(result.sent).toBe(false);
    if (!result.sent) expect(result.reason).toContain("verified destination address");
  });
});
