# shield-mcp — the Basyrix Shield plugin for ChatGPT

An MCP server that lets ChatGPT help someone check their own phone for mercenary spyware and
stalkerware, using the same detection engine and Free/Pro rules as the Basyrix Shield web and
Android apps. Free and Pro accounts can both use it.

```
ChatGPT ──► https://spyshield.basyrix.com/mcp ──► frontends/spyshield ──► shield-mcp ──► spyshield-api
             (OAuth: https://spyshield.basyrix.com/auth/oauth/* ──► auth-api)
```

Everything is on `spyshield.basyrix.com`: the Shield frontend forwards `/mcp` and
`/.well-known/oauth-protected-resource` here, and `/.well-known/oauth-authorization-server` and
`/auth/oauth/*` to auth-api. One origin means one session cookie: the consent screen, the Shield
sign-in (with free sign-up) and the plugin all line up without cross-site redirects.

## What it can do

| Tool | Account | What it does |
|---|---|---|
| `check_link` | none (Pro gets full detail) | Checks a pasted message or URL against spyware/malware infrastructure. |
| `get_hunt_guide` | none | Step-by-step checks for iPhone or Android: where to look, red flags, and which field each answer goes in (`src/hunt.ts`). |
| `check_device_findings` | free or Pro | Runs what the user found (apps, device admins, accessibility, notification access, profiles, domains, files, settings) through detection as a `manual` scan. |
| `scan_device_file` | free or Pro | Opens the scanner widget for an iPhone sysdiagnose or Android bug report. |
| `submit_device_scan` | free or Pro | Widget-only (`visibility: ["app"]`): submits the indicators the widget extracted. |
| `list_scans`, `get_scan` | free or Pro | The user's Shield history. |
| `get_shield_account` | free or Pro | Their plan, and what Pro adds. |

The plugin package — manifest, MCP config and the `hunt-for-spyware` skill that tells ChatGPT how
to run a safe, honest hunt — is in [`plugins/basyrix-shield`](../../plugins/basyrix-shield).

## Privacy

- **Diagnostic files never leave the device.** The widget runs `app/spyshield-web/parsers.js` (the
  web scanner's extractor, inlined at build time) inside ChatGPT's sandboxed frame, with an empty
  CSP allowlist, so it can't fetch anything. Only the extracted fields (process names, app ids,
  domains, crash process names) go to `submit_device_scan`. Those pass through ChatGPT on the way.
- **Manual checks send only what the user reports.** The skill tells the model never to guess or
  fill in fields.
- **The assistant sees verdicts and findings**, which the user is asking it to explain.

## Auth

auth-api is an OAuth 2.1 authorization server (`services/auth-api/src/oauth.ts`):
dynamic client registration for public clients, PKCE S256 only, redirect URIs limited to ChatGPT's
hosts, a consent screen that can't be framed, opaque `bxo_` access tokens (1h) and rotating `bxt_`
refresh tokens (30 days, reuse revokes the family). Tokens carry the resource
`https://spyshield.basyrix.com/mcp` and the `spyshield` scope, and shared auth clamps them to the
spyshield surface. In spyshield-api they reach only `/spyshield/me` and `/spyshield/scans*` — never
fleet enrollments, webhooks, God's Eye or admin routes. A password reset or account deletion revokes
them, and a disabled account's tokens stop working on the next request.

## Development

```bash
npm ci
npm run build:widget   # after editing widget/ or app/spyshield-web/parsers.js
npm run typecheck
npm test               # fails if src/widget.generated.ts is stale
```

The tests drive the real spyshield-api app behind the service binding, with the real indicator
snapshot, so detection and Free/Pro gating are exercised for real.

## Deploying

Order matters the first time, because each Worker binds the next:

1. `services/auth-api` and `services/spyshield-api` (OAuth endpoints; plugin-token rules).
2. `services/shield-mcp`.
3. `frontends/spyshield` (adds the `SHIELD_MCP` binding — it fails to deploy if shield-mcp doesn't exist yet).

`deploy-workers.yml` covers 1–2 and `deploy-frontends.yml` covers 3. If 3 runs first on the merge
push, re-run it once 2 is done.

## Connecting it in ChatGPT

1. ChatGPT **Settings → Security and login → Developer mode** on.
2. **Plugins → +**, MCP server URL `https://spyshield.basyrix.com/mcp`, authentication **OAuth**.
   ChatGPT discovers the metadata, registers itself and opens the Basyrix consent screen.
3. Sign in (or create a free Shield account) and **Allow**.
4. Try: *"I think my partner is tracking my Android phone"*, or paste a suspicious text.

For the full plugin (skill included), point `@plugin-creator` at the connected server, or use the
local marketplace in `.agents/plugins/marketplace.json` with the ChatGPT desktop app.

Before public submission to the plugin directory, set `_meta.ui.domain` on the widget resource
(`src/index.ts`, `widgetResource()`) to the dedicated origin OpenAI assigns.
