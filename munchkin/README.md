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
munchkin --serious ...                                   # no persona
munchkin --policy policy/engagement.toml ...             # your own policy
```

Chat commands: `/paste` (multi-line payload/code, end with `EOF`), `"""` blocks, `/tools`, `/swarm`,
`/policy`, `/usage`, `/think`, `/reset`, `/pet`, `/quit`.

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
agent loop and swarm against a scripted fake Anthropic client, so no API key is needed.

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
  tests/
```
