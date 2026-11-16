# Basyrix Shield browser preview

Load this directory as an unpacked Manifest V3 extension in Chrome/Edge, enroll a **browser** device
at Shield `/protection`, and enter its one-time token in the extension's popup/options page. Production
API activation and a reachable machine route must be completed first.

Supported composers: ChatGPT, Claude and Gemini. Local detection covers credential patterns, private
key markers, email addresses, Luhn-checked payment cards and configured literal keywords. Policies
monitor, warn or block. File input/change events are held for inspection before the app can upload;
warn permits one unchanged action. Prompts and files never enter background messages or API payloads.

No universal network interception, direct inference API protection, voice/image/drag-and-drop
classification, AI-account recognition, MCP controls or tamper protection. Vendor DOM selectors require
live compatibility validation. See [`docs/shield-endpoint-preview.md`](../../docs/shield-endpoint-preview.md).

Tests: `node --test extensions/shield-browser/test/*.cjs` from the repository root. The focused GitHub
workflow also tests the management page and composer interception in a real headless browser.
