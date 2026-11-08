---
name: design-rules
description: Check and apply the Basyrix design system and UI rules (tokens, icon set, the 20 "vibecoded" bans, the 20 UX laws, motion, product media) before any UI change ships. Use this whenever you touch a Basyrix surface (app/*.html, home/, frontends/, marketing/app, soc-response-atlas, secops/soc-monitor/frontend), change colours, fonts, icons, copy, page titles, animation or layout, add a page or component, or are asked to review, audit or "check the design rules", even if the user doesn't name the rules.
---

# Basyrix design rules

`CLAUDE.md` ("Design system and UI rules") is the source of truth. This skill is the workflow for applying it. Read that section before you edit UI. If this file and CLAUDE.md disagree, CLAUDE.md wins. Fix this file in the same change.

The rules exist because these products sell security to analysts. A page that looks templated reads as untrustworthy. Two CI scripts catch the mechanical slips. Everything else is judgment, and that's on you.

## 1. Before editing

- Find the surface in the CLAUDE.md surface table so you know which copy of the tokens and icons it uses:
  - `app/` pages inline the token and icon blocks between markers.
  - Marketing uses `marketing/app/globals.css` and `icons.tsx`.
  - Atlas is a custom static build (`soc-response-atlas/site/`): one stylesheet, no framework; icons are the shared `.bxi` classes.
  - The soc-monitor React build uses `src/styles.css`.
- Use tokens (`var(--cyan)`, `var(--surface2)`, `var(--muted)`...), never raw hex. To change a token, edit `design/tokens.css`. Then paste the new line into every `basyrix-tokens` block and into the three mirrors (marketing, Atlas, soc-monitor). The check script compares `app/` and `home/` only. It does not check the mirrors, so they drift silently if you skip them.
- To change an icon, edit `design/icons/icons.json` and run `node scripts/build-icons.mjs`. Never edit a generated copy by hand: `--check` will fail and your edit will be overwritten.

## 2. While editing: the rules the scripts don't catch

`check-design-rules.mjs` only greps for banned strings. It cannot see these, so review your diff for them:

| Rule | What to look for |
| --- | --- |
| 5 Coloured-border cards | `border-left: 3px+` used as an accent stripe on a card. A blockquote rule or a CSS arrow triangle is fine. |
| 7 Contrast | Text colour darker than `--muted` on a dark surface, and low-alpha text. |
| 8 Icon tiles | A row of feature cards, each with a decorative icon over the title. |
| 9 Badge over H1 | A pill or chip directly above the headline. |
| 11 Stock kit | shadcn, Radix themes, MUI or Chakra imports. |
| 12 Fade-in on scroll | An `IntersectionObserver` that toggles visibility or opacity. Using one to start playback (product-video, the spyshield demo) is fine. |
| 14 Hover opacity | `:hover { opacity }`. A `:disabled` state is exempt. |
| 15 Spacing | Gaps or padding off the 4px scale (4, 8, 12, 16, 24, 32, 48). |
| 16 Page titles | `<title>` must be `Basyrix \| Page`. The script only bans em dashes, so a `·` separator or a missing `\|` gets through. |
| 17 Buzzwords | "AI-native", "seamless", "next-gen", "unlock" and similar. Say what it does. |
| UX 2 Fitts | Clickable targets under 32px on desktop or 44px on touch. |
| UX 11 Von Restorff | More than one accent or red element competing in a view. |
| Motion | New loops or transitions without a `prefers-reduced-motion` fallback. |

Run the advisory scan for a first pass. It flags candidates but never fails, because each hit needs judgment:

```bash
node .claude/skills/design-rules/scripts/review-ui.mjs            # whole repo
node .claude/skills/design-rules/scripts/review-ui.mjs app/mail.html   # specific files
```

## 3. Before you call it done

Run these from the repo root. They match the CI job "Design rules (CLAUDE.md)" and the CLAUDE.md merge checklist.

```bash
node scripts/build-icons.mjs --check
node scripts/build-app-menu.mjs --check
node scripts/check-design-rules.mjs
```

Then run the build or test for each surface you touched:

- `app/`: `cd app && npm ci && npm test` (Playwright).
- `marketing/`: `npm run lint && npm test`.
- `soc-response-atlas/`: `npm run build`.
- `secops/soc-monitor/frontend/`: `npm run build`.

Finally:

- Check each changed page at **1440px and 390px**. Use `run`, or Playwright with Chromium at `/opt/pw-browsers/chromium`. The `app` launch config in `.claude/launch.json` serves `app/` on port 8734. Nothing should be hidden on first paint, and nothing should scroll horizontally at 390px.
- If the change shows up in a marketing clip, re-record it: `node scripts/capture-product-media.mjs <scene>`. This needs `cd app && npm ci` and ffmpeg built with libx264 and libvpx-vp9.

## Reporting

When you review or finish UI work, report results by rule number, so the reader can find each rule in CLAUDE.md:

```
Design rules: icons OK, rules OK (15 pages)
Manual review: #16 app/council.html title "Basyrix Council" -> "Basyrix | Council"
Viewports: 1440 ok, 390 ok (fabric.html, council.html)
Not run: soc-monitor build (not touched)
```

List what you didn't run and why. Never present a partial check as a pass.
