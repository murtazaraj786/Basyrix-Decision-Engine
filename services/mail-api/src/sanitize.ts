/**
 * HTML sanitisation for mail bodies, in both directions.
 *
 * Built on `HTMLRewriter` rather than regular expressions. That is the whole point of this module:
 * mail HTML is adversarial input, and a regex "sanitiser" is defeated by any of the dozens of
 * parser-quirk tricks (`<img src=x onerror=...>` split across attributes, `<svg><script>`,
 * `javascript:` with embedded newlines/entities, mXSS via innerHTML re-parsing). HTMLRewriter is
 * the same streaming parser Cloudflare uses in production, so what it sees is what a browser sees.
 *
 * Two directions, deliberately different:
 *
 * - `sanitizeComposedHtml` runs on what *our* composer produced, before it is stored or sent. The
 *   allowlist is the formatting vocabulary the WYSIWYG editor can emit, nothing more.
 * - `sanitizeInboundHtml` runs on received mail before the portal renders it. Stricter still:
 *   remote images are neutralised by default (they are read-receipt trackers), and every link is
 *   forced to open in a new context with no referrer.
 *
 * The reading pane *also* renders inside a sandboxed iframe (see app/mail.html). This is the second
 * of those two layers, not a replacement for it. Neither is sufficient alone.
 */

/** Elements a mail body may contain. Anything not listed is unwrapped (children kept, tag dropped)
 * or, for the dangerous set below, removed entirely along with its contents. */
const ALLOWED_ELEMENTS = new Set([
  "p", "div", "span", "br", "hr",
  "h1", "h2", "h3", "h4", "h5", "h6",
  "b", "strong", "i", "em", "u", "s", "strike", "del", "ins", "mark", "sub", "sup", "small",
  "ul", "ol", "li", "dl", "dt", "dd",
  "blockquote", "pre", "code", "kbd", "samp",
  "a", "img", "figure", "figcaption",
  "table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption", "colgroup", "col",
  "audio", "video", "source", "track",
]);

/**
 * Removed *with their contents*, not unwrapped. Unwrapping `<script>` would paste its body into
 * the document as text, which is harmless, but unwrapping `<style>` leaks CSS source into the
 * rendered output and unwrapping `<title>`/`<head>` produces visible junk. Removing outright is
 * both safer and tidier.
 */
const DROP_WITH_CONTENT = new Set([
  "script", "style", "iframe", "object", "embed", "applet", "frame", "frameset", "noframes",
  "noscript", "template", "head", "title", "base", "link", "meta", "form", "input", "button",
  "select", "option", "textarea", "xml", "svg", "math",
]);

/** Per-element attribute allowlist. Everything else is stripped -- crucially every `on*` handler,
 * which is covered by not being listed rather than by a blocklist that could miss one. */
const ALLOWED_ATTRIBUTES: Record<string, Set<string>> = {
  a: new Set(["href", "title"]),
  img: new Set(["src", "alt", "title", "width", "height"]),
  video: new Set(["src", "controls", "width", "height", "poster", "preload"]),
  audio: new Set(["src", "controls", "preload"]),
  source: new Set(["src", "type"]),
  track: new Set(["src", "kind", "srclang", "label"]),
  td: new Set(["colspan", "rowspan", "align", "valign"]),
  th: new Set(["colspan", "rowspan", "align", "valign", "scope"]),
  col: new Set(["span", "width"]),
  colgroup: new Set(["span"]),
  table: new Set(["width", "border", "cellpadding", "cellspacing", "align"]),
  blockquote: new Set(["cite"]),
};

/** Allowed on any permitted element. `style` is included because a WYSIWYG editor cannot express
 * colour/alignment/font without it -- it is separately scrubbed by `sanitizeStyle` below. */
const GLOBAL_ATTRIBUTES = new Set(["style", "class", "dir", "lang"]);

/**
 * CSS properties a mail body may set. An allowlist again, because the dangerous CSS surface is
 * large and grows: `position`/`z-index` enable clickjacking overlays, `behavior`/`-moz-binding`
 * execute script in older engines, and anything taking a `url()` is an exfiltration channel.
 */
const ALLOWED_CSS_PROPERTIES = new Set([
  "color", "background-color", "font-family", "font-size", "font-weight", "font-style",
  "text-align", "text-decoration", "line-height", "letter-spacing",
  "margin", "margin-top", "margin-bottom", "margin-left", "margin-right",
  "padding", "padding-top", "padding-bottom", "padding-left", "padding-right",
  "border", "border-top", "border-bottom", "border-left", "border-right",
  "border-color", "border-width", "border-style", "border-radius", "border-collapse",
  "width", "height", "max-width", "max-height", "min-width",
  "display", "vertical-align", "white-space", "word-break", "overflow-wrap",
]);

/**
 * URL schemes a link or media reference may use.
 *
 * `cid:` is what makes inline multimedia work at all -- it addresses a part within the same MIME
 * message and is how every mail client has embedded images since RFC 2392. `data:` is allowed only
 * for images, and only for a known-safe image subtype: `data:image/svg+xml` is script-bearing and
 * is rejected below, which is the one case people routinely get wrong.
 */
const SAFE_SCHEMES = new Set(["http:", "https:", "mailto:", "cid:", "tel:"]);
const SAFE_DATA_IMAGE = /^data:image\/(png|jpeg|jpg|gif|webp|avif);base64,[a-z0-9+/=\s]+$/i;

/**
 * Resolves a URL's scheme the way a browser does, rather than the way a naive `startsWith` does.
 * Leading control characters and whitespace are stripped (browsers ignore them, so `\x01javascript:`
 * still executes), and HTML entities are decoded first (`&#106;avascript:` is `javascript:`).
 */
function schemeOf(raw: string): string | null {
  const decoded = raw
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#(\d+);?/g, (_, dec) => String.fromCharCode(parseInt(dec, 10)))
    .replace(/[\x00-\x20]+/g, "")
    .toLowerCase();
  const match = /^([a-z][a-z0-9+.-]*):/.exec(decoded);
  return match ? `${match[1]}:` : null; // no scheme at all => relative, which is safe
}

export interface UrlPolicy {
  /** Whether `http(s):` references are permitted. Inbound rendering sets this false for images so
   * that remote trackers do not fire until the reader explicitly asks for them. */
  allowRemote: boolean;
  /** Whether `data:` image URIs are permitted. */
  allowDataImages: boolean;
}

function isSafeUrl(raw: string | null | undefined, policy: UrlPolicy): boolean {
  if (!raw) return false;
  const value = raw.trim();
  if (SAFE_DATA_IMAGE.test(value)) return policy.allowDataImages;
  const scheme = schemeOf(value);
  if (scheme === null) return true; // relative URL
  if (!SAFE_SCHEMES.has(scheme)) return false;
  if ((scheme === "http:" || scheme === "https:") && !policy.allowRemote) return false;
  return true;
}

/** Drops disallowed properties, and any declaration whose value smuggles a `url()`, an
 * `expression()` or an escape sequence -- all three are script/exfiltration vectors in CSS. */
export function sanitizeStyle(style: string): string {
  return style
    .split(";")
    .map((declaration) => declaration.trim())
    .filter(Boolean)
    .filter((declaration) => {
      const colon = declaration.indexOf(":");
      if (colon < 1) return false;
      const property = declaration.slice(0, colon).trim().toLowerCase();
      const value = declaration.slice(colon + 1).trim().toLowerCase();
      if (!ALLOWED_CSS_PROPERTIES.has(property)) return false;
      if (value.includes("url(") || value.includes("expression(") || value.includes("\\")) return false;
      return true;
    })
    .join("; ");
}

export interface SanitizeResult {
  html: string;
  /** Remote references that were stripped because `allowRemote` was false. The portal surfaces the
   * count as "N remote images blocked", with a per-message opt-in to load them. */
  blockedRemoteRefs: number;
}

async function rewrite(html: string, policy: UrlPolicy): Promise<SanitizeResult> {
  let blockedRemoteRefs = 0;

  const rewriter = new HTMLRewriter()
    .on("*", {
      element(element) {
        const tag = element.tagName.toLowerCase();

        if (DROP_WITH_CONTENT.has(tag)) {
          element.remove();
          return;
        }

        if (!ALLOWED_ELEMENTS.has(tag)) {
          // Unwrap rather than remove: an unknown wrapper element should not take the reader's
          // actual message text with it. `html`/`body` land here on a full document and are
          // correctly reduced to their contents.
          element.removeAndKeepContent();
          return;
        }

        const allowed = ALLOWED_ATTRIBUTES[tag] ?? new Set<string>();
        for (const [name, value] of [...element.attributes]) {
          const attribute = name.toLowerCase();

          if (!allowed.has(attribute) && !GLOBAL_ATTRIBUTES.has(attribute)) {
            element.removeAttribute(name);
            continue;
          }

          if (attribute === "style") {
            const cleaned = sanitizeStyle(value);
            if (cleaned) element.setAttribute(name, cleaned);
            else element.removeAttribute(name);
            continue;
          }

          if (attribute === "href" || attribute === "src" || attribute === "poster" || attribute === "cite") {
            const imageLike = tag === "img" || tag === "video" || tag === "audio" || tag === "source";
            if (!isSafeUrl(value, policy)) {
              // Distinguish "blocked because remote" from "blocked because hostile": only the
              // former is worth reporting to the reader as something they can choose to undo.
              if (imageLike && schemeOf(value.trim())?.startsWith("http")) blockedRemoteRefs += 1;
              element.removeAttribute(name);
            }
          }
        }

        if (tag === "a") {
          // Forced on every surviving link. `noopener` denies the opened page a handle back to the
          // portal via window.opener; `noreferrer` stops the portal's URL -- which can carry a
          // message id -- leaking into a third party's referrer logs.
          element.setAttribute("target", "_blank");
          element.setAttribute("rel", "noopener noreferrer nofollow");
        }
      },
    });

  const output = await rewriter.transform(new Response(html)).text();
  return { html: output, blockedRemoteRefs };
}

/** Outbound: what our own composer produced. Remote and data images both allowed -- the author
 * chose them, and inline media is the entire point of the multimedia composer. */
export function sanitizeComposedHtml(html: string): Promise<SanitizeResult> {
  return rewrite(html, { allowRemote: true, allowDataImages: true });
}

/**
 * Inbound: untrusted mail. `loadRemote` defaults to false so a tracking pixel cannot report the
 * message as read merely because the portal displayed it; the reader opts in per message.
 */
export function sanitizeInboundHtml(html: string, loadRemote = false): Promise<SanitizeResult> {
  return rewrite(html, { allowRemote: loadRemote, allowDataImages: true });
}

/** Plain-text alternative derived from the HTML body. Every message we send is multipart/alternative
 * -- a text/html-only message scores badly with spam filters and is unreadable in text-only
 * clients, which still exist in exactly the regulated environments this product sells into. */
export function htmlToPlainText(html: string): string {
  return html
    .replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|tr|li|h[1-6])>/gi, "\n")
    .replace(/<li[^>]*>/gi, "  - ")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\n{3,}/g, "\n\n")
    .split("\n")
    .map((line) => line.trimEnd())
    .join("\n")
    .trim();
}
