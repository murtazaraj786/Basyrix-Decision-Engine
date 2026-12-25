# CLAUDE.md: Basyrix-Decision-Engine

Standing instructions for Claude (and any engineer) working in this repo. Product context, auth phases and launch status live in `memory.md`; read it first. This file holds the rules every change must follow.

## Current engineering handoff (24 December 2026)

Read the [Shield engineering handoff](docs/handovers/2026-12-24-shield-handoff.md) before
continuing work in this area; it supersedes older Shield release notes in `memory.md`.
It records the security/dependency repairs, merged and draft PRs, verified release/CI
evidence, public sites, platform limits and outstanding gates. Verify current main and
live manifests again before claiming a release.

- Android signed 1.0.7 is published and verified with the original certificate. Private local
  file/APK checks, location-free native Family safety, foreground own-device maps and local
  enterprise posture are distinct features. Contextual permission reviews are not infection
  verdicts. No complete real-time AV, production EDR, remote containment or remote GPS.
- Windows/browser 0.1.2 unsigned preview is published; release run
  [51562392053](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51562392053)
  succeeded and the [public manifest](https://spyshield.basyrix.com/downloads/agents/shield-agents-release.json)
  matched GitHub release asset digests. Independent gated download/live host install, trusted
  desktop signing, store distribution, Apple signing and physical endpoint tests remain outstanding.
- Remote Family, guardian, corporate equipment and wearable location are not enabled.
  #137 remains a reviewed-consent correction draft, not a live grant system; #129 was not
  merged. Never bypass the disabled capability or infer consent from circle membership.
  Keep consent tests synthetic and private maps first-party. No personal data in product captures.
- God's Eye is retired as a current product. Retained historical routes/filenames are
  compatibility surfaces, not GPS, and old product captures must not be reused.

## Platform facts

- The Cloudflare account is on **Workers Paid** (since 2026-07-26, reconfirmed by the owner 2026-10-09). Cloudflare Containers, 30s CPU per request and Paid D1 limits are all available. Older comments that say "Free plan" or "not on Workers Paid" are stale: fix them when you touch the file, and never design around Free-plan limits.
- Maps use the self-hosted Protomaps basemap in `app/basemap/` (built by `node scripts/build-basemap.mjs`, Basyrix tokens, same-origin). Never point a map at a third-party tile host or a keyed tile API.

## Design system and UI rules

These rules apply to **every Basyrix surface**. Nothing ships that breaks them, and `node scripts/check-design-rules.mjs` (CI job "Design rules") enforces the mechanical parts.

| Surface | Source | Served at |
| --- | --- | --- |
| Basyrix Shield marketing home | `marketing/app/page.tsx`, `spyshield-home.tsx`, `spyshield-section.tsx` | basyrix.com |
| Enterprise security marketing | `marketing/app/enterprise/` | basyrix.com/enterprise |
| Basyrix Shield scanner, privacy, delete-account | `app/spyshield*.html` | spyshield.basyrix.com |
| Retired God's Eye compatibility (not a current product) | `integrations/gods-eye-view/` + `frontends/godseye/` | historical hostname |
| Legacy fleet-map compatibility (no live GPS) | `app/spyshield-godseye.html` | spyshield.basyrix.com/fleet-map |
| Shield protection preview and corporate inventory readiness | `app/spyshield-protection.html` | spyshield.basyrix.com/protection |
| Shield own-device map (foreground, local-only) | `app/spyshield-web/own-location.html` | spyshield.basyrix.com/my-location |
| SecOps monitor | `app/monitor.html` (backend Worker `services/secops-portal`) | secops.basyrix.com |
| Cloud and security engineering labs | `app/labs.html` + `frontends/labs/` | labs.basyrix.com |
| Embedded official Floci console (upstream interface requested by owner) | `frontends/labs/src/console.ts` + Container UI | sandbox.basyrix.com |
| Decision Engine | `app/fabric.html` | deceng.basyrix.com |
| Business Operations | `app/operate.html` (+ `services/operate-api`) | operate.basyrix.com |
| Basyrix Code (pipeline security, builder) | `app/code.html` (+ `services/code-api`) | code.basyrix.com |
| Hyper-Automation | `app/automation.html` | auto.basyrix.com |
| Council and Council chat | `app/council.html` | council.basyrix.com |
| Profile settings (all apps) | `settingsPageResponse()` in `frontends/shared/frontend.js` | `/settings` on every app |
| Mail, mail admin, secure message | `app/mail.html`, `app/mail-admin.html`, `app/secure.html` | mail.basyrix.com |
| Login, access denied | `app/login.html`, `app/access-denied.html` | every app |
| SOC Response Atlas | `soc-response-atlas/` (wrapped by `frontends/atlas`) | atlas.basyrix.com |
| Root holding page | `home/index.html` | |

### Shared tokens

`design/tokens.css` is the single source of truth for colour, type and radius:

- Background `#0A0C10`, surfaces `#0F1117` / `#161B26` / `#1E2433`, border `#1E2D40`.
- Colours come from the Basyrix logo: ice `#C9F7FF`, cyan `#3CCFF2`, blue `#2A7BE0`, navy `#0F45A6` (`--brand-*`).
- One accent: the logo cyan `#37C3EC` (`--cyan`). Status: green `#10B981`, amber `#F59E0B`, red `#EF4444`.
- `--icon-paint` is the logo's own top-to-bottom gradient, cyan `#3CCFF2` to blue `#2A7BE0`. It is the one gradient used for fills, and only on icons.
- Text `#E2E8F0`, secondary `#94A3B8`, muted `#8391A7`. Muted is the darkest text colour allowed, and it clears 4.5:1 on every surface.
- Type: the system sans stack (`--font-sans`) and system mono stack (`--font-mono`). No web fonts. The marketing site alone keeps its condensed display face for headlines.
- Radius 8px for cards and panels, 6px for inputs and buttons.

The `app/` CSP allows inline styles only, so each page inlines the block verbatim between the `basyrix-tokens:start` / `basyrix-tokens:end` markers. To change a token, edit `design/tokens.css`, paste the new line into every marked block, then run the check. Page-specific aliases (for example `--panel` in fabric and God's Eye) go in a second `:root` after the marker and must point at shared tokens. The marketing site (`marketing/app/globals.css` `:root`) and Atlas (`soc-response-atlas/site/`, which prepends `design/tokens.css`, `design/icons.css` and the shared app menu to its stylesheet at build time, so it cannot drift) mirror the same values.

### 20 things that make an app look vibecoded: never ship these

1. **Purple-to-blue gradients.** No purple accent and no violet. The accent is the logo cyan; the only fill gradient is the logo's cyan-to-blue on icons. The only purple is the Atlas "purple" coverage-status dot, which is data.
2. **Gradient hero text.** Headline emphasis is solid `--cyan`. No `background-clip: text`.
3. **Emojis in headings.** Headings are words. Status glyphs (✓ ✕ ⚠) belong in data cells, not titles.
4. **Inter everywhere.** Use the token font stacks. Inter is not in any stack.
5. **Coloured-border cards.** No thick left-border accent stripes on cards. Show state with a status pill or the border colour of the whole card, and only when state is real (selected, failed, gated).
6. **Glassmorphism cards.** No `backdrop-filter`. Overlays, sticky headers and HUD panels use opaque token surfaces.
7. **Low-contrast dark mode.** Body text at least 4.5:1, large text and UI at least 3:1. Never go darker than `--muted` on a dark surface.
8. **Three icon boxes in a row.** Feature grids carry a number or real content, not a decorative icon tile over each title.
9. **Badge above the headline.** No "NEW" pill or eyebrow chip stacked over the H1. An announcement is a plain text link.
10. **Lucide icons everywhere.** No Lucide or any other stock icon kit, and no emoji or dingbats standing in for icons. Use the Basyrix set (see Icons below). Icons go only where they help scanning.
11. **Untouched shadcn UI.** No stock component kit. Build from the tokens.
12. **Fade-in on scroll.** Content is visible on first paint. `[data-reveal]` is a no-op and the reveal observer is gone. Don't bring it back. Scroll-linked storytelling that swaps content (the enterprise cinematic sequence) is fine; hiding content until it scrolls in is not.
13. **Cursor-following beams, glows or tilt.** No `pointermove`-driven 3D tilt, spotlight or glare sweep. Pointer handlers are for functionality only, like the map coordinate readout.
14. **Buttons that fade on hover.** Hover changes border or background colour, never opacity.
15. **Inconsistent spacing.** Use a 4px base scale (4, 8, 12, 16, 24, 32, 48...). Equal elements get equal gaps.
16. **Em dashes everywhere.** No em dashes in user-facing copy, titles or meta. Use a comma, colon, full stop or parentheses. Page titles are `Basyrix | Page`. Empty table cells show `-`. Code comments are exempt.
17. **Generic buzzword copy.** Say what the product does ("groups duplicate alerts into one situation"), not "AI-native", "seamless", "next-gen" or "unlock".
18. **Serif italic accents.** No serif fonts and no italic serif emphasis words.
19. **Space Grotesk plus Instrument Serif.** Neither font is used.
20. **Grain over a gradient.** No noise or grain overlays, and no decorative gradient washes or animated aurora blobs. A 1px hairline that fades out is the only gradient allowed.

### 20 UX laws: apply them to every screen

1. **Hick's law.** Fewer choices mean faster decisions. One primary action per view, and secondary actions grouped.
2. **Fitts's law.** Make key actions large and close to where the eye already is. Minimum 32px target on desktop, 44px on touch.
3. **Jakob's law.** Users expect familiar patterns. Same header, nav, settings wheel, login and toast behaviour on every Basyrix app.
4. **Miller's law.** People hold about 7±2 items. Chunk long lists into groups and paginate or tab beyond that.
5. **Aesthetic-usability effect.** Polish earns trust. Consistent tokens and alignment are part of security UX.
6. **Pareto principle.** Put the 20% of features that do 80% of the work (triage, decide, approve) first.
7. **Occam's razor.** Prefer the simplest design that works. Remove anything that doesn't help a decision.
8. **Parkinson's law.** Work expands to fill time. Give flows clear limits, defaults and timeouts.
9. **Postel's law.** Accept loose input (pasted messages, any URL form, either case) and send precise, validated output.
10. **Peak-end rule.** Make the verdict and the final confirmation the clearest moments: the scan result, run complete, message sent.
11. **Von Restorff effect.** One thing stands out per view. Only the primary CTA or the critical item gets the accent or red.
12. **Zeigarnik effect.** Show progress on unfinished work: scan progress, setup steps, pending approvals.
13. **Tesler's law.** Complexity can't go to zero. The system absorbs it (policy gates, enrichment), not the analyst.
14. **Doherty threshold.** Respond within 400ms. Show immediate feedback (pressed state, skeleton, spinner) for anything slower.
15. **Goal-gradient effect.** People speed up near a goal. Show steps remaining and how close they are.
16. **Law of proximity.** Related controls sit together. Separate groups with space, not boxes.
17. **Law of similarity.** Same function, same look. One button style per role across all apps.
18. **Law of closure.** Clear, complete shapes. Panels have consistent borders and radius.
19. **Law of common region.** Group related items in one container (a panel or card) with a heading.
20. **Law of uniform connectedness.** Connect related steps visually, like the Trigger → Reason → Gate → Action → Audit lanes.

### Icons

`design/icons/icons.json` is the only icon source: 73 icons on a 24px grid, 1.75 stroke, square ends, mitred corners, built around the Basyrix hex mark. The editable reference sheet lives in Adobe Express ("Basyrix Icon Set").

- To add or change an icon, edit `icons.json` and run `node scripts/build-icons.mjs`. It regenerates every copy: `design/icons/*.svg`, `design/icons.css`, the CSS inlined into each `app/` page between `basyrix-icons` markers, the Decision Engine's `ICONS` map, and `marketing/app/icons.tsx`. CI runs it with `--check`.
- App pages (static HTML, CSP inline-only): `<i class="bxi bxi-warning"></i>` in markup or `innerHTML`. Where the page builds DOM with `textContent`, use the page's `ico(name)` / `elI(tag, cls, icon, text)` helpers. Never put icon markup into a `textContent` path.
- CSS-drawn icons (list ticks, `::after` marks) use `mask: var(--bxi)` with a `bxi-<name>` class on the element or an ancestor.
- Marketing: `<Icon name="arrow-right" />`. Atlas: `<i class="bxi bxi-arrow-right"></i>` (the shared `design/icons.css` is part of its stylesheet).
- Icons are painted with the logo gradient (`--icon-paint`), so icons and logo read as one family. Status icons (`warning`, `ok`, `check`, `close`, `block`, `empty`, `siren`), icons inside an element with an inline `color`, and icons under `.bxi-plain` (put it on filled buttons) use the surrounding text colour instead, so red, amber and green keep their meaning. In the Decision Engine, `icon(name, 'style="color:…"')` does the same. Marketing `<Icon>` defaults to the text colour; pass `tone="brand"` for standalone marks.
- The mail composer's emoji picker inserts user content and is the one allowed emoji list.

### App menu

Every app page has the same menu: a `menu` button at the start of the header that opens one drawer listing every Basyrix app (grouped Operate, Communicate, Protect, Learn), the current app marked, plus Settings and Log in/out. It replaces the per-page rows of app links, which differed page to page and disappeared on phones.

- Source: `design/app-menu/app-menu.html`. Run `node scripts/build-app-menu.mjs` to inline it into every `app/` page that has a `data-appmenu-open` button (between `basyrix-appmenu` markers). CI runs it with `--check`.
- To add an app, add one `.appmenu-item` to the source and its host to `HOSTS`. Don't add app links to individual headers.

### Hand-offs between apps

The apps pass work to each other with URL parameters, never auto-running anything on arrival:

- `council.basyrix.com/?q=` fills the question. The person still presses Ask.
- `auto.basyrix.com/?name=&payload=` names the workflow and sets the trigger payload (JSON).
- `mail.basyrix.com/?compose=1&subject=&body=` opens a draft. Nothing is sent.

### Motion

Decorative animation is not banned. The ban covers the specific patterns in the list above (#12, #13, #14, #20), because they are what makes a site read as templated. What we use instead:

- **Product motion first.** Show the product working: decisions moving through gates, scans running, logs streaming. The enterprise page plays looping clips recorded from the real apps (see Product media).
- **Purposeful UI motion.** State changes, progress (Zeigarnik, goal-gradient), confirmations, the live-status pulse. Keep it under 400ms for direct feedback (Doherty).
- **Ambient brand motion** is allowed when it is slow, subtle and never hides content: the hero float cards, the cinematic scan line, the marquee.
- **Always** honour `prefers-reduced-motion`: stop loops and show the final state or the poster still.

### Product media

`marketing/public/product/*.{webm,mp4,jpg}` are recorded, not hand-made. `node scripts/capture-product-media.mjs [scene ...]` serves `app/`, stubs each backend with demo data, drives the product with a visible cursor and encodes VP9 WebM (first) plus H.264 MP4 (Safari) with a JPG poster. It needs `app/` dependencies (`cd app && npm ci`) and ffmpeg with libx264 and libvpx-vp9. Re-record whenever a product's UI changes, and keep the demo data realistic and free of real customer data. `marketing/app/product-video.tsx` plays a clip only while it is on screen.

### Before you merge UI work

- `node scripts/build-icons.mjs --check`, `node scripts/build-app-menu.mjs --check` and `node scripts/check-design-rules.mjs` pass.
- `app`: `npm test` (Playwright). `marketing`: `npm run lint && npm test`. `soc-response-atlas`: `npm run build`.
- Check the changed pages at 1440px and 390px. Nothing should be invisible on first paint, and nothing should scroll horizontally on mobile.
- If you changed a product UI that appears on the marketing site, re-record its clip.
