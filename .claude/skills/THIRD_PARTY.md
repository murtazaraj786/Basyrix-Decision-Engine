# Third-party Claude Code skills

Design skills vendored into this repo so Claude Code produces less generic front-ends for
Basyrix (app/, marketing/, frontends/, soc-response-atlas/, munchkin's phone UI). Claude Code
loads every folder here that has a `SKILL.md` and uses it when a task matches its description.

Skills are instructions that Claude follows, so they are treated like any other dependency:
pinned to a commit, licence checked, reviewed before vendoring, and checksummed.

| Skill folder | Upstream | Pinned commit | Licence | What was copied |
|---|---|---|---|---|
| `design-taste-frontend/` | [Leonxlnx/taste-skill](https://github.com/Leonxlnx/taste-skill) | `ce26fc25c0e5e8cab638f883de62d9a86ee5e45b` | MIT | `skills/taste-skill/SKILL.md` (v2). Style variants and research notes not copied. |
| `ui-ux-pro-max/` | [nextlevelbuilder/ui-ux-pro-max-skill](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill) | `09170eec67eefd46a7ae85de61b40c194020f997` | MIT | `.claude/skills/ui-ux-pro-max/` without `scripts/tests/`. The repo's other skills (slides, banners, brand, ...) not copied. |
| `design-motion-principles/` | [kylezantos/design-motion-principles](https://github.com/kylezantos/design-motion-principles) | `4a9ca879f24a361f4dca4174fe2da0f67b5ddee3` | MIT | `skills/design-motion-principles/` in full. |

Each folder carries its upstream `LICENSE`.

## Local modifications

- `ui-ux-pro-max/SKILL.md`: the 11 script invocations used
  `"${CLAUDE_PLUGIN_ROOT}/.claude/skills/ui-ux-pro-max/scripts/search.py"`, which is only set
  when installed as a plugin. Rewritten to the repo-relative
  `.claude/skills/ui-ux-pro-max/scripts/search.py`. No other changes anywhere.

## Review notes (2026-10-03)

- **Prompt injection / hidden content:** read the instruction files and searched all text files
  for override phrasing ("ignore previous", "don't tell the user", ...), credential or exfiltration
  instructions, HTML comments, and zero-width/bidi characters. Nothing found.
- **Executable code:** only `ui-ux-pro-max/scripts/*.py` (Python standard library, no
  dependencies). No network access (`urllib.parse` is used for URL parsing only), no subprocess or
  dynamic code execution, reads `COLORTERM` for terminal colours. It writes only with
  `--persist`, only to `design-system/<slugified-name>/`, slugifies names (no `../` escape), and
  never overwrites an existing file without `--force`. Data is static CSV/JSON.
- **Behaviour to be aware of:** `design-taste-frontend` tells Claude to `npm install` an official
  design-system package (Material, Fluent, Carbon, Primer, Radix, shadcn, GOV.UK, ...) when a
  brief clearly matches one. Those are new dependencies; review them like any other package
  change. `ui-ux-pro-max` states it does not install packages.
- **Not vendored, used as references only:**
  - [VoltAgent/awesome-claude-design](https://github.com/VoltAgent/awesome-claude-design)
    (`8f746b5`, MIT): an index of 68 DESIGN.md files hosted on getdesign.md, mostly inspired by
    real brands. Useful for inspiration; don't ship another company's look as Basyrix's.
  - [bergside/design-md-chrome](https://github.com/bergside/design-md-chrome) (`8e07614`, MIT):
    a Chrome extension that extracts a DESIGN.md from the open tab. Manifest V3, permissions
    `activeTab`, `scripting`, `storage`, `downloads`, no host permissions, no network calls in
    its code. Install it yourself via chrome://extensions → Load unpacked.

## Verify / update

```bash
sha256sum -c .claude/skills/third_party.sha256      # detects any local change
```

To update a skill: clone upstream at the new commit, diff it against the vendored copy, review
the diff the same way as above, copy it in, re-apply the local modification, then regenerate:

```bash
find .claude/skills -type f ! -name third_party.sha256 ! -name THIRD_PARTY.md ! -path '*/__pycache__/*' \
  | sort | xargs sha256sum > .claude/skills/third_party.sha256
```
