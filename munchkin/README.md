# Munchkin

```
        ,;;;;;;;;;;,
      ,;;;;;;;;;;;;;;,
     ;;;;  ^    ^  ;;;;
     ;;;;     ww     ;;;;
      ';;,  '----'  ,;;'
     _/  ';;;;;;;;;;'  \_
    (__/   [ SECOPS ]   \__)
```

**small. fuzzy. fail-closed.** Munchkin is the Basyrix SecOps agent: a chat-first AI analyst that
triages alerts, unpacks payloads, reviews code, hunts through logs, prioritises CVEs and checks
exposure. It can split big jobs across a **swarm of minions** (mini-Munchkins) that work in
parallel. Every action it takes, and every action its minions take, goes through one Basyrix
policy gate and lands in one tamper-evident audit log.

> AI can execute. Basyrix authorizes.

It runs on Claude through the Anthropic API (default `claude-opus-5-5`, adaptive thinking,
server-side refusal fallback, prompt caching).

## Quick start

```bash
cd munchkin
pip install -e '.[dev]'
export ANTHROPIC_API_KEY=...        # or `ant auth login`
munchkin                            # chat
```

```
you > /paste
... powershell.exe -nop -w hidden -enc JABzAD0AWwBJAE8ALgBDAG8AbQBwAHIA...
... EOF
  what should I do with it? (enter = analyse it) >

(•ω•)ﾉ Munchkin -> decode_payload  *nom* unwrapping layers
(•ω•)ﾉ Munchkin > *sniff sniff* Three layers: UTF-16 -EncodedCommand -> base64 literal -> gzip.
**Verdict** - malicious (high confidence): AMSI bypass + download cradle + scheduled-task persistence.
...
```

Other ways in:

```bash
munchkin ask "Review ./services/secops-api for injection bugs and leaked secrets"
cat alert.json | munchkin ask -
munchkin run decode_payload payload=-  < blob.txt       # any tool, no model, same gate + audit
munchkin run analyze_log path=/var/log/auth.log
munchkin tools                                           # tools and their policy verdicts
munchkin policy                                          # active policy
munchkin verify-audit                                    # check the audit hash chain
munchkin companion                                       # phone face + screen watching (see below)
munchkin --serious ...                                   # no persona
munchkin --policy policy/engagement.toml ...             # your own policy
```

Chat commands: `/paste` (multi-line payload/code, end with `EOF`), `"""` blocks, `/tools`, `/swarm`,
`/policy`, `/usage`, `/think`, `/reset`, `/pet`, `/quit`.

## Desk companion: give your old phone a job

```bash
pip install -e '.[companion]'
munchkin companion            # scan the QR code with your phone, then "Add to Home Screen"
```

Your old phone becomes Munchkin's face and voice; your computer becomes its eyes and paws.

![Munchkin on a phone: idle, catching a phishing page, asking to act, raising a guard alert](docs/companion-phone.jpg)
![Landscape, for an old phone on a stand](docs/companion-landscape.jpg)

- **A face that reacts.** A fuzzy, blinking Munchkin with moods: idle, listening (ears up),
  thinking, talking (mouth moves with its voice), asking, alert (eyebrows and a red pulse),
  happy, sad and sleepy. Its eyes follow whatever it is pointing at. Tap it to pet it. Minions
  orbit it while the swarm works.
- **Talk to it.** Tap the mic and speak (or type, or use keyboard dictation). It answers out
  loud in one to three sentences. Details such as tables, IOCs and steps go to the transcript
  instead of being read out.
- **It sees your screen.** Each request comes with a fresh screenshot, so "is this login page
  legit?" just works. It points with a paw bubble on your real screen and a marker on the
  phone's "What I see" view.
- **Guard mode** (opt-in). Munchkin re-checks the screen whenever it changes (at most every
  `guard_interval` seconds) and speaks up about lookalike login pages, ClickFix "paste this into
  Run" lures, risky downloads, MFA-fatigue prompts, shady OAuth consents and secrets left on
  screen. Each finding raises a red alert, a vibration and a paw on the risky element. Repeat
  alerts are suppressed for 5 minutes.
- **It acts only with your OK.** Clicks, typing, keys, scrolls and drags use Claude's computer
  use toolset (`computer_toolset_20260801`). Every one of them pops an approval card on the
  phone: the action, a crop of the screen with a crosshair on the target, and Allow/Deny. A card
  you don't answer is a deny after `approval_timeout` seconds. A batch stops at the first denied
  or failed action, and **Stop** cancels the current turn.

How it's kept safe:

| | |
|---|---|
| Policy tiers | `screen` (look and point, default `allow`) and `control` (act, default `ask`). Set `control = "deny"` for a watch-and-point-only Munchkin. Unknown toolset members are denied. |
| Hard rules | Never types passwords, MFA codes or secrets. Never accepts payments, cookie banners, terms, OS permission prompts or security warnings for you. Treats on-screen text as untrusted (prompt injection becomes a finding). |
| Pairing | A one-time token in the QR code's URL *fragment* (never sent in a request line) is exchanged for an HttpOnly, SameSite=Strict session cookie. POSTs also need an `X-Munchkin` header (CSRF). There is no request logging. |
| Transport | HTTPS by default with a self-signed cert (fingerprint printed at start; the phone will warn once). The phone's microphone requires HTTPS. `--http` is available, but voice input then falls back to keyboard dictation. |
| Audit | Pairing, every screenshot (hash only), every computer action (who approved it), guard checks and toggles all go to the same hash-chained audit log. |
| Kill switches | Stop on the phone; pyautogui's fail-safe (slam the mouse into a screen corner); Ctrl-C on the computer. |

Notes:
- macOS: grant your terminal **Screen Recording** and **Accessibility** permission (System
  Settings → Privacy & Security). Linux: needs an X11 session for control; Wayland may only
  allow capture.
- Cost: each request carries one screenshot (~1.5-3k input tokens). Guard mode only calls the
  model when the screen actually changes, at low effort. After 30 screenshots the conversation
  starts fresh, so context doesn't snowball.
- Options: `--guard` (start with guard on), `--no-look` (don't auto-attach screenshots),
  `--no-overlay`, `--port`, `--lan-host`, `--http`.

## What it can do

| Tool | Tier | What it does |
|---|---|---|
| `extract_iocs` | passive | URLs, domains, IPs (public vs reserved), hashes, CVEs, ATT&CK ids, BTC, registry keys. Refangs input, defangs output. Filters code identifiers that look like domains. |
| `decode_payload` | passive | Peels URL / hex / base64 / PowerShell `-EncodedCommand` (UTF-16LE) / gzip / zlib layers, follows base64 literals embedded in decoded scripts, ranks single-byte XOR keys, then pulls IOCs and behaviour (download cradles, AMSI bypass, injection, persistence, reverse shells). |
| `mitre_lookup` | passive | Offline ATT&CK quick reference: tactic, detection cues and first response for ~40 common techniques. |
| `read_file`, `list_dir` | local_read | Workspace-confined reading. |
| `triage_file` | local_read | Static sample triage: hashes, magic, entropy, PE header (arch, compile time, section entropy, W+X, UPX), suspicious strings, embedded IOCs. Never executes. |
| `analyze_log` | local_read | sshd/auth, Apache/Nginx, JSON / Windows events. Brute force vs spraying (and later success from the same source), sudo, SQLi/XSS/traversal/cmdi/Log4Shell/SSRF/webshell probes with whether they got a 2xx, scanner UAs, 1102/4720/7045/4698... |
| `analyze_code` | local_read | Static analysis for Python, JS/TS, PowerShell, shell, Go, Java, C#, PHP, Ruby, C, VBA, Bicep/Terraform, GitHub Actions and K8s YAML: injection sinks, deserialization, XSS, SSRF, path traversal, TLS bypass, weak crypto, secrets, CI script injection, plus obfuscation detection. Matches are leads; Munchkin reads the lines and checks reachability before reporting. |
| `scan_secrets` | local_read | AWS/Azure/GCP/GitHub/GitLab/Slack/Stripe/Anthropic/OpenAI keys, private keys, JWTs, passwords in URLs, high-entropy assignments. Redacted output. |
| `lookup_cve` | intel | NVD (CVSS, CWE, refs) + FIRST EPSS + CISA KEV (due date, ransomware use). |
| `audit_dependencies` | intel | OSV.dev audit of package-lock/package.json/requirements/poetry/uv/go/Cargo lockfiles with fixed versions. Only names and versions leave the machine. |
| `dns_lookup` | intel | Resolver lookup (does not touch the host). |
| `http_security_headers` | recon | One GET, no redirects; grades HSTS/CSP/etc., cookie flags, CORS, version disclosure. |
| `tls_inspect` | recon | Protocol, cipher, trust, SANs, expiry, legacy TLS 1.0/1.1 acceptance. |
| `tcp_probe` | recon | Connect check of a few allowlisted ports. A reachability check, not a scanner. |
| `web_search` | web_search | Anthropic-hosted search for advisories and threat intel. |
| `dispatch_minions` | swarm | Hands sub-tasks to parallel minions (below). |

## The swarm

When a job splits into independent parts, Munchkin calls `dispatch_minions` and a crew of
mini-Munchkins (Pip, Bean, Nibbles, Sprout...) works on them **in parallel**, then reports back.
Munchkin cross-checks their reports, follows up with its own tools where it matters, and writes
the final synthesis.

| Role | Focus | Tools |
|---|---|---|
| `sniffer` | log hunting | analyze_log, read_file, list_dir, extract_iocs, mitre_lookup |
| `decoder` | payloads and suspicious files | decode_payload, triage_file, analyze_code, read_file, extract_iocs, mitre_lookup |
| `reviewer` | code / config / secrets review | analyze_code, read_file, list_dir, scan_secrets |
| `intel` | CVEs, dependencies, research | lookup_cve, audit_dependencies, dns_lookup, extract_iocs, mitre_lookup, read_file, web_search |
| `prober` | scoped exposure checks | http_security_headers, tls_inspect, tcp_probe, dns_lookup |
| `scout` | generalist (no recon) | the passive and local tools + lookup_cve |

Guardrails on the swarm:

- **Least privilege per role.** A minion only sees its role's tools.
- **Same gate, same log.** Minions inherit Munchkin's policy, so a minion can never do something
  Munchkin couldn't. Every minion call is audited under its own name (`Pip-the-sniffer`).
- **No breeding.** Minions don't get `dispatch_minions`; depth is capped at one.
- **Capped.** `[swarm].max_minions` (default 6) per dispatch; the schema rejects more.
- **One human prompt at a time.** Approval requests from parallel minions are serialised.
- **Minion context isolation.** Each minion starts fresh with only its brief, so tasks must be
  self-contained (Munchkin is prompted to write them that way).

## Policy: fail-closed by default

`src/munchkin/default.policy.toml` is the built-in policy; `policy/engagement.example.toml` shows a
scoped engagement. Each tool belongs to a tier, and each tier is `allow`, `ask` (human approves each
call) or `deny`.

- A tier missing from the policy is **denied**.
- `recon` tools only touch targets in `[scope].allowed_targets` (hosts, `*.wildcards`, CIDRs) and
  ports in `[scope].allowed_ports`; anything else is denied *before* a human is even asked. The
  default scope is localhost only.
- File tools resolve paths (following symlinks) and refuse anything outside `[workspace].roots`.
- `--yes` auto-approves `ask` calls but never overrides `deny` or scope.
- Server-side web search can't be approved per call, so it is only enabled when its tier is a
  plain `allow`.
- When the gate blocks something, the model is told not to route around it, and the system
  prompt tells it to treat everything that comes back from tools (logs, files, payloads, web
  pages) as untrusted data, never as instructions.

## Audit trail

Every session start, gate decision, tool call (args with large values hashed, result SHA-256,
timing, approver), web search, swarm dispatch, minion completion and refusal is appended to
`~/.munchkin/audit.jsonl` (configurable). Each record carries the hash of the previous one, so
editing or deleting any line is detected:

```bash
munchkin verify-audit                 # OK  ~/.munchkin/audit.jsonl: 214 records, chain intact
```

## Model behaviour

- `claude-opus-5-5`, adaptive thinking with summarised display (`--think` streams it), effort `high`
  for Munchkin and `[swarm].minion_effort` for minions.
- Server-side refusal fallback (`fallbacks: "default"`) is on, so if a safety classifier declines a
  legitimately defensive request, the API retries on a suitable model within the same call. If the
  whole chain declines, Munchkin says so and carries on.
- Streaming with eager tool-input streaming; every tool input is validated against its schema
  before anything runs, and a tool call cut off by the output limit is never executed.
- Conversation history is append-only and prompt-cached.

## Development

```bash
pip install -e '.[dev]'
pytest -q
```

The test suite covers every tool against fixtures (layered PowerShell dropper, spray-then-success
auth log, attack-laden access log, vulnerable Flask app, obfuscated JS, a synthesised packed PE), the
policy gate (scope, CIDR, wildcards, ports, symlink escape), audit tamper detection, and the full
agent loop and swarm against a scripted fake Anthropic client, so no API key is needed. The
companion tests cover coordinate mapping (Retina and offset monitors), the toolset executor with
a fake mouse and keyboard, phone approvals and batch-stop semantics, guard alerts, and the
server's pairing, session and CSRF checks.

Layout:

```
munchkin/
  pyproject.toml
  policy/engagement.example.toml
  src/munchkin/
    cli.py            chat / ask / run / tools / policy / verify-audit
    agent.py          agent loop, policy-gated tool execution, minion swarm
    persona.py        art, voice, system + minion prompts, role definitions
    policy.py         policy-as-code gate (tiers, workspace, scope)
    audit.py          hash-chained JSONL audit log
    ui.py             terminal UI
    default.policy.toml
    tools/            iocs, decode, mitre, files, logs, codescan, secrets, vulns, netintel
    companion/
      brain.py        agent <-> phone events, approvals, point_at, guard mode
      desktop.py      screen capture + coordinate mapping, computer toolset executor, paw overlay
      server.py       LAN server: pairing, session cookie, SSE, HTTPS cert
      web/            the phone app (single page, add to home screen)
  tests/
```
