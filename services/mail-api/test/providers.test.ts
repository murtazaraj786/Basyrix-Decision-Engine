import { describe, expect, it } from "vitest";
import { resolveProvider } from "../src/providers";
import { graphConfigFromEnv } from "../src/providers/graph";
import { SENSITIVITY_LABELS, findLabel, labelHeaders, msipLabelHeader } from "../src/labels";
import { htmlToPlainText, sanitizeStyle } from "../src/sanitize";
import type { Env } from "../src/env";

const bare = {} as Env;
const withGraph = {
  MS_TENANT_ID: "contoso.onmicrosoft.com",
  MS_CLIENT_ID: "11111111-2222-3333-4444-555555555555",
  MS_CLIENT_SECRET: "secret",
  MS_MAILBOX: "soc@basyrix.com",
} as Env;

describe("graphConfigFromEnv", () => {
  it("requires all four values -- a half-configured provider fails at send time, which is worse", () => {
    expect(graphConfigFromEnv(bare)).toBeNull();
    expect(graphConfigFromEnv({ ...withGraph, MS_CLIENT_SECRET: undefined } as Env)).toBeNull();
    expect(graphConfigFromEnv({ ...withGraph, MS_MAILBOX: undefined } as Env)).toBeNull();
    expect(graphConfigFromEnv(withGraph)).not.toBeNull();
  });
});

describe("resolveProvider", () => {
  it("uses Cloudflare when Microsoft 365 is not configured", () => {
    expect(resolveProvider(bare).capabilities.name).toBe("cloudflare");
  });

  it("switches to Graph automatically once the credentials exist -- no flag to forget to flip", () => {
    expect(resolveProvider(withGraph).capabilities.name).toBe("graph");
  });

  it("honours an explicit MAIL_PROVIDER override, so a cutover can be rehearsed and rolled back", () => {
    expect(resolveProvider({ ...withGraph, MAIL_PROVIDER: "cloudflare" } as Env).capabilities.name).toBe("cloudflare");
    expect(resolveProvider({ ...bare, MAIL_PROVIDER: "cloudflare" } as Env).capabilities.name).toBe("cloudflare");
  });

  /**
   * The failure this guards against: a deployment that believes it is on 365 and is quietly
   * sending unprotected mail through Cloudflare, with Purview enforcing nothing.
   */
  it("refuses MAIL_PROVIDER=graph without credentials rather than silently downgrading", () => {
    expect(() => resolveProvider({ ...bare, MAIL_PROVIDER: "graph" } as Env)).toThrow(/not configured/i);
  });
});

describe("provider capabilities", () => {
  it("only claims the encryption modes each transport can genuinely deliver", () => {
    const cloudflare = resolveProvider(bare).capabilities;
    // No raw MIME means S/MIME and PGP cannot survive the transport, so they are not offered.
    expect(cloudflare.acceptsRawMime).toBe(false);
    expect(cloudflare.supportedEncryption).not.toContain("smime");
    expect(cloudflare.supportedEncryption).not.toContain("pgp");
    expect(cloudflare.supportedEncryption).toContain("portal");
    expect(cloudflare.enforcesLabels).toBe(false);

    const graph = resolveProvider(withGraph).capabilities;
    expect(graph.acceptsRawMime).toBe(true);
    expect(graph.supportedEncryption).toContain("smime");
    expect(graph.supportedEncryption).toContain("pgp");
    expect(graph.enforcesLabels).toBe(true);
  });

  it("switches inline media from hosted links to embedded parts under Graph", () => {
    expect(resolveProvider(bare).capabilities.inlineMedia).toBe("hosted");
    expect(resolveProvider(withGraph).capabilities.inlineMedia).toBe("cid");
  });
});

describe("sensitivity labels", () => {
  it("resolves known labels and rejects everything else", () => {
    expect(findLabel("confidential")?.display).toBe("Confidential");
    expect(findLabel("made-up")).toBeNull();
    expect(findLabel(null)).toBeNull();
  });

  it("marks exactly the two labels Purview protects by default", () => {
    expect(SENSITIVITY_LABELS.filter((label) => label.protects).map((label) => label.name)).toEqual([
      "confidential",
      "highly-confidential",
    ]);
  });

  /** msip_labels is a flat key=value list, not JSON, and Exchange transport rules match on
   * specific fields within it -- Method in particular, whose absence makes some rules skip. */
  it("writes the MIP header fields transport rules match on", () => {
    const header = msipLabelHeader(findLabel("confidential")!, "tenant-1");
    expect(header).toContain("_Enabled=True");
    expect(header).toContain("_Method=Standard");
    expect(header).toContain("_SiteId=tenant-1");
    expect(header).toContain("_Name=Confidential");
    expect(header).not.toContain("{");
  });

  it("emits both our own classification header and the Microsoft one", () => {
    const headers = labelHeaders(findLabel("confidential"), "tenant-1");
    expect(headers["X-Basyrix-Classification"]).toBe("confidential");
    expect(headers.msip_labels).toBeTruthy();
    expect(headers.Sensitivity).toBe("Company-Confidential");
  });

  it("adds no headers at all when nothing is labelled", () => {
    expect(labelHeaders(null, "tenant-1")).toEqual({});
  });

  it("leaves the protection headers off an unprotected label", () => {
    expect(labelHeaders(findLabel("public"), "tenant-1").Sensitivity).toBeUndefined();
  });
});

describe("sanitizeStyle", () => {
  it("keeps the formatting properties a WYSIWYG editor actually emits", () => {
    expect(sanitizeStyle("color: #ff0000; font-weight: bold")).toBe("color: #ff0000; font-weight: bold");
  });

  it("drops properties that enable clickjacking overlays", () => {
    expect(sanitizeStyle("position: fixed; z-index: 9999; color: red")).toBe("color: red");
  });

  it("drops any declaration carrying url(), expression() or a CSS escape", () => {
    expect(sanitizeStyle("background-color: url(https://tracker.example/p.gif)")).toBe("");
    expect(sanitizeStyle("width: expression(alert(1))")).toBe("");
    expect(sanitizeStyle("color: \\72 ed")).toBe("");
  });

  it("drops malformed declarations instead of passing them through", () => {
    expect(sanitizeStyle("colorred; ;; font-size: 12px")).toBe("font-size: 12px");
  });
});

describe("htmlToPlainText", () => {
  it("produces a readable text alternative -- a text part is required for spam scoring", () => {
    const text = htmlToPlainText("<h1>Title</h1><p>First line.<br>Second line.</p><ul><li>One</li><li>Two</li></ul>");
    expect(text).toContain("Title");
    expect(text).toContain("First line.");
    expect(text).toContain("Second line.");
    expect(text).toContain("- One");
    expect(text).not.toContain("<");
  });

  it("discards script and style contents rather than rendering them as prose", () => {
    const text = htmlToPlainText("<p>Visible</p><script>alert(1)</script><style>p{color:red}</style>");
    expect(text).toBe("Visible");
  });

  it("decodes the entities a composer emits", () => {
    expect(htmlToPlainText("<p>Tom &amp; Jerry &lt;tag&gt; &quot;q&quot;</p>")).toBe('Tom & Jerry <tag> "q"');
  });

  it("collapses the run of blank lines block tags leave behind", () => {
    expect(htmlToPlainText("<p>a</p><p></p><p></p><p>b</p>")).toBe("a\n\nb");
  });
});
