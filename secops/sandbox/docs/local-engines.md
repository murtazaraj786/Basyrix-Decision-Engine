# Local Sandbox Engine Guide

This document explains how to run the Sandbox in local development mode,
configure real backend engines when you have them, and test submission routing.

---

## Running with `localMockEngine` (zero configuration)

This is the default for local development. No external services are needed.

```bash
cd src/webapp
cp .env.example .env        # already has SANDBOX_ENGINE_MODE=mock
npm install
npm run dev
```

The app will start on `http://localhost:3001`.
All submissions will be processed by the `localMockEngine`, which returns
deterministic fake results without fetching URLs or executing any files.

Verify it's working:

```bash
# Create a submission
curl -s -X POST http://localhost:3001/api/submissions \
  -H "Content-Type: application/json" \
  -d '{"sampleName":"test-url","source":"manual","artifact_type":"url","url":"https://example.com"}' | jq

# Trigger analysis (will use localMockEngine automatically)
curl -s -X POST http://localhost:3001/api/submissions/<id>/analyze | jq
```

Expected `analyze` response includes:
- `selected_engine: "localMockEngine"`
- `routing_reason: "sandbox_engine_mode_is_mock"`
- `fallback_used: false`
- `verdict: "suspicious"` / `confidence: 55`
- `normalized_summary` with mock evidence refs
- `analysis_result` roll-up (engine, status, verdict, confidence, evidence_refs)

---

## Checking engine availability

The `GET /api/engines/status` endpoint reports which engines are enabled and
configured. It never returns API keys, usernames, or any other secret.

```bash
curl -s http://localhost:3001/api/engines/status | jq
```

```json
{
  "engines": [
    { "name": "localMockEngine", "enabled": true,  "configured": true,  "base_url_present": false },
    { "name": "lookyloo",       "enabled": false, "configured": false, "base_url_present": true  },
    { "name": "assemblyline",   "enabled": false, "configured": false, "base_url_present": false },
    { "name": "cape",           "enabled": false, "configured": false, "base_url_present": false }
  ]
}
```

- `enabled` reflects the engine's `*_ENABLED` flag.
- `configured` is true only when the engine is enabled **and** has all the
  config it needs (base URL, plus user + API key for Assemblyline).
- `base_url_present` lets you confirm the URL is set without revealing it.

---

## Verifying engine routing

Set `SANDBOX_ENGINE_MODE=real` in your `.env` to activate the routing rules:

| Artifact type | Routes to (when enabled + configured) | Fallback |
|---|---|---|
| `url` | Lookyloo | `localMockEngine` |
| `exe`, `dll`, `msi`, `docm`, `xlsm`, `ps1`, `js`, `vbs` | CAPE | `localMockEngine` |
| `file`, `pdf`, `zip`, `hash`, `sha256`, `unknown` | Assemblyline | `localMockEngine` |

An engine is only used when its `*_ENABLED` flag is `true` **and** it has the
required config. Otherwise the router falls back to `localMockEngine`,
sets `fallback_used: true`, and records why in `blocked_reason`.

```bash
# In real mode with Lookyloo disabled, a URL falls back to the mock engine:
curl -s -X POST http://localhost:3001/api/submissions/<id>/analyze | jq '{selected_engine, fallback_used, blocked_reason}'
# {
#   "selected_engine": "localMockEngine",
#   "fallback_used": true,
#   "blocked_reason": "lookyloo_not_configured"
# }
```

### Verifying the sensitive-artifact guard

A submission marked `sensitive: true` is never sent to an external engine
unless `ALLOW_EXTERNAL_SUBMISSION=true`. Instead it falls back to the mock
engine with `blocked_reason: "sensitive_external_submission_disabled"`.

---

## Configuring Lookyloo for URL analysis

> **Warning — do not submit customer-sensitive URLs to any public scanner.**
> Only use Lookyloo instances that your organisation controls.

1. Run a local Lookyloo instance (Docker is the easiest):

```bash
docker run -p 5100:5100 ghcr.io/lookyloo/lookyloo:latest
```

2. Update your `.env`:

```env
SANDBOX_ENGINE_MODE=real
LOOKYLOO_ENABLED=true
LOOKYLOO_BASE_URL=http://localhost:5100
LOOKYLOO_API_KEY=          # leave empty if no auth configured
LOOKYLOO_TIMEOUT_SECONDS=120
```

3. Confirm it is configured, then test a URL submission:

```bash
curl -s http://localhost:3001/api/engines/status | jq '.engines[] | select(.name=="lookyloo")'
# { "name": "lookyloo", "enabled": true, "configured": true, "base_url_present": true }

curl -s -X POST http://localhost:3001/api/submissions \
  -H "Content-Type: application/json" \
  -d '{"sampleName":"phishing-test","source":"analyst","artifact_type":"url","url":"https://example.com"}' | jq .id

curl -s -X POST http://localhost:3001/api/submissions/<id>/analyze | jq .selected_engine
# "lookyloo"
```

> **Note:** The Sandbox never exposes the Lookyloo UI URL to analysts.
> Evidence is accessed only through the Sandbox API evidence refs.

---

## CAPE and Assemblyline — optional heavy engines

CAPE and Assemblyline are full sandbox engines that require significant
infrastructure to run locally. They are not needed for everyday development.

- **CAPE**: Dynamic analysis of executables (EXE, DLL, scripts).
  Requires a Windows analysis VM or Linux KVM setup. See the
  [CAPE documentation](https://capev2.readthedocs.io/) for setup details.

- **Assemblyline 4**: File / hash triage with 100+ analysis services.
  Requires Docker Compose with multiple containers. See the
  [Assemblyline documentation](https://cybercentrecanada.github.io/assemblyline4_docs/).

Both adapters are implemented as scaffolds that return `engine_not_configured`
until their `*_ENABLED` flag is set, they have valid config, and the real API
integration is completed (marked with `TODO` in the source).

### Enable Assemblyline later

Assemblyline is only considered configured when **all four** values are set:

```env
SANDBOX_ENGINE_MODE=real
ASSEMBLYLINE_ENABLED=true
ASSEMBLYLINE_BASE_URL=https://al.internal
ASSEMBLYLINE_USER=<service-account>
ASSEMBLYLINE_API_KEY=<your-key>
```

### Configure CAPE as a remote endpoint later

CAPE typically runs on dedicated analysis infrastructure. Point the Sandbox at
its API endpoint — do not vendor CAPE into this repo.

```env
SANDBOX_ENGINE_MODE=real
CAPE_ENABLED=true
CAPE_BASE_URL=http://cape.internal
CAPE_API_KEY=<your-key>
```

After enabling either engine, confirm with `GET /api/engines/status` before
submitting anything.

---

## Security reminders

- **Never** submit customer-sensitive URLs to public or shared scanner services.
  Set `ALLOW_EXTERNAL_SUBMISSION=false` (the default) to enforce this.
- Set `ALLOW_EXTERNAL_SUBMISSION=true` only after explicitly confirming that the
  target engine is an organisation-controlled instance.
- Analysts interact with analysis results only through the Sandbox API.
  Backend engine UI URLs (Lookyloo, CAPE, Assemblyline) must not appear in
  analyst-facing API responses.
- Do not commit `.env` to source control. `.env.example` is the reference template.

---

## Running tests

```bash
cd src/webapp
npm test
```

Tests cover engine loading, `localMockEngine` full lifecycle, and all
routing rules. Tests use Jest with mocked HTTP responses — no real engine
connectivity is required.
