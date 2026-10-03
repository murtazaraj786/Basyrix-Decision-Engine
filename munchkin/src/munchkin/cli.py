"""munchkin - command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import persona as p
from .audit import AuditLog, verify
from .policy import PolicyError, load_policy
from .tools import ToolInputError, all_tools, validate

HELP = """\
  just type      chat with Munchkin (paste alerts, payloads, code, questions)
  /paste         paste a multi-line payload or code block; finish with a line containing only EOF
  \"\"\"            also starts/ends a multi-line block
  /tools         list tools and what policy says about each
  /swarm         show minion roles
  /policy        show the active policy
  /usage         token usage this session
  /think         toggle showing Munchkin's thinking summaries
  /serious       toggle the cute persona
  /reset         forget this conversation
  /pet           ...
  /quit          bye
"""


# -- helpers ---------------------------------------------------------------------------

def _tool_table(policy) -> str:
    rows = []
    for t in all_tools():
        verdict = policy.tier_verdict(t.tier).verdict
        if t.tier == "recon":
            verdict += " (in-scope targets only)"
        rows.append(f"  {t.name:<24} {t.tier:<11} {verdict}")
    swarm = policy.tier_verdict("swarm").verdict
    rows.append(f"  {'dispatch_minions':<24} {'swarm':<11} {swarm} (max {policy.max_minions})")
    rows.append(f"  {'web_search':<24} {'web_search':<11} {policy.tier_verdict('web_search').verdict}")
    return "\n".join(rows)


def _policy_summary(policy) -> str:
    return "\n".join([
        f"  policy     {policy.id} v{policy.version}  ({policy.source})",
        f"  tiers      {json.dumps(policy.tiers)}",
        f"  workspace  {', '.join(str(r) for r in policy.roots)}",
        f"  scope      {', '.join(policy.allowed_targets) or '(none: recon disabled)'}",
        f"  swarm      max {policy.max_minions} minions, effort {policy.minion_effort}",
        f"  audit      {policy.audit_path}",
    ])


def _read_block(first: str = "") -> str:
    lines = [first] if first else []
    while True:
        try:
            line = input(p.dim("... "))
        except EOFError:
            break
        if line.strip() in ("EOF", '"""'):
            break
        lines.append(line)
    return "\n".join(lines)


def _build_agent(args, policy, ui):
    import anthropic

    from .agent import Agent, Settings

    audit = AuditLog(policy.audit_path, enabled=not args.no_audit)
    settings = Settings(model=args.model, effort=args.effort, serious=args.serious, auto_approve=args.yes)
    client = anthropic.Anthropic()
    agent = Agent(client, policy, audit, settings, ui)
    audit.record("session_start", agent="Munchkin", model=args.model, policy=f"{policy.id}@{policy.version}", version=__version__)
    return agent


def _ask_safely(agent, ui, content) -> None:
    import anthropic

    try:
        agent.ask(content)
    except anthropic.AuthenticationError:
        ui.notice("Munchkin", f"{p.FACES['sad']} no valid credentials. Set ANTHROPIC_API_KEY (or run `ant auth login`).", "error")
    except anthropic.RateLimitError:
        ui.notice("Munchkin", f"{p.FACES['sleepy']} rate limited; give me a moment and try again.", "warn")
    except anthropic.APIConnectionError:
        ui.notice("Munchkin", f"{p.FACES['sad']} can't reach the API. Check network/proxy.", "error")
    except anthropic.APIStatusError as e:
        ui.notice("Munchkin", f"{p.FACES['sad']} API error {e.status_code}: {e.message}", "error")
    except KeyboardInterrupt:
        ui.notice("Munchkin", "*stops* interrupted; that turn was dropped.", "warn")


# -- commands --------------------------------------------------------------------------

def cmd_chat(args, policy) -> int:
    from .ui import TerminalUI

    ui = TerminalUI(serious=args.serious, show_thinking=args.think)
    print(p.banner("happy", args.serious))
    print(p.dim(f"  model {args.model} · effort {args.effort} · policy {policy.id} v{policy.version} · /help for commands\n"))
    agent = _build_agent(args, policy, ui)

    while True:
        try:
            line = input(p.pink("\nyou > ") if not args.serious else "\nyou > ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        cmd = line.strip()
        if not cmd:
            continue
        if cmd in ("/quit", "/exit", "/q"):
            break
        if cmd == "/help":
            print(HELP)
            continue
        if cmd == "/tools":
            print(_tool_table(policy))
            continue
        if cmd == "/policy":
            print(_policy_summary(policy))
            continue
        if cmd == "/swarm":
            for role, spec in p.MINION_ROLES.items():
                print(f"  {p.lilac(role):<20} {spec['focus']}\n  {'':<11}{p.dim(', '.join(spec['tools']))}")
            continue
        if cmd == "/usage":
            u = agent.usage
            print(f"  requests {u.requests} · in {u.input_tokens} · out {u.output_tokens} · cache read {u.cache_read} · cache write {u.cache_write}")
            continue
        if cmd == "/think":
            ui.show_thinking = not ui.show_thinking
            print(p.dim(f"  thinking summaries {'on' if ui.show_thinking else 'off'}"))
            continue
        if cmd == "/serious":
            print(p.dim("  restart with or without --serious to switch persona (keeps the prompt cache stable)."))
            continue
        if cmd == "/reset":
            agent.messages.clear()
            print(p.dim("  *shakes off* fresh start."))
            continue
        if cmd == "/pet":
            print(f"  {p.pink(p.FACES['happy'])} {p.pet()}")
            continue
        if cmd == "/paste":
            block = _read_block()
            note = input(p.dim("  what should I do with it? (enter = analyse it) > ")).strip() or "Analyse this. Decode/deobfuscate if needed, identify behaviour and IOCs, and give me a verdict."
            content = f"{note}\n\n<pasted>\n{block}\n</pasted>"
        elif cmd.startswith('"""'):
            content = _read_block(cmd[3:])
        else:
            content = line
        _ask_safely(agent, ui, content)

    if not args.serious:
        print(p.pink(f"\n{p.FACES['sleepy']} {p.goodbye()}"))
    return 0


def cmd_ask(args, policy) -> int:
    from .ui import TerminalUI

    prompt = " ".join(args.prompt)
    if prompt == "-" or (not prompt and not sys.stdin.isatty()):
        prompt = sys.stdin.read()
    if not prompt.strip():
        print("nothing to ask", file=sys.stderr)
        return 2
    ui = TerminalUI(serious=args.serious, show_thinking=args.think)
    agent = _build_agent(args, policy, ui)
    _ask_safely(agent, ui, prompt)
    return 0


def cmd_run(args, policy) -> int:
    """Run one tool directly, no model involved. Same policy gate, same audit log."""
    tools = {t.name: t for t in all_tools()}
    tool = tools.get(args.tool)
    if tool is None:
        print(f"unknown tool '{args.tool}'. Try: {', '.join(sorted(tools))}", file=sys.stderr)
        return 2
    kwargs = {}
    for kv in args.kv:
        if "=" not in kv:
            print(f"expected key=value, got '{kv}'", file=sys.stderr)
            return 2
        k, v = kv.split("=", 1)
        if v == "-":
            v = sys.stdin.read()
        else:
            try:
                v = json.loads(v)
            except ValueError:
                pass
        kwargs[k] = v
    try:
        validate(tool.schema, kwargs)
    except ToolInputError as e:
        print(f"invalid input: {e}", file=sys.stderr)
        return 2
    decision = tool.decide(policy, kwargs)
    if decision.verdict == "ask" and not args.yes:
        ans = input(f"{tool.name}: {decision.reason}. Allow? [y/N] ").strip().lower()
        decision_ok = ans in ("y", "yes")
    else:
        decision_ok = decision.verdict in ("allow", "ask")
    audit = AuditLog(policy.audit_path, enabled=not args.no_audit)
    if not decision_ok:
        audit.record("tool_denied", agent="cli", tool=tool.name, reason=decision.reason)
        print(f"blocked by policy: {decision.reason}", file=sys.stderr)
        return 3
    out = tool.func(policy, **kwargs)
    from .audit import sha256_text

    audit.record("tool_call", agent="cli", tool=tool.name, verdict="allow", result_sha256=sha256_text(out))
    print(out)
    return 0


def cmd_companion(args, policy) -> int:
    """Desk companion: serve the phone face, watch/point/act on this computer."""
    import threading

    import anthropic

    from .agent import Settings
    from .companion.brain import Brain
    from .companion.desktop import Screen, make_overlay
    from .companion.server import CompanionServer, ensure_cert, lan_ip, print_pairing

    try:
        import mss  # noqa: F401
        import PIL  # noqa: F401
    except ImportError:
        print("companion needs extras: pip install -e '.[companion]'", file=sys.stderr)
        return 2

    ip = args.lan_host or lan_ip()
    tls, fingerprint = None, None
    if not args.http:
        try:
            cert, key, fingerprint = ensure_cert(policy.audit_path.parent, sorted({ip, "127.0.0.1", "localhost"}))
            tls = (cert, key)
        except ImportError:
            print("HTTPS needs 'cryptography' (pip install -e '.[companion]'); falling back to --http. "
                  "Voice input on the phone needs HTTPS.", file=sys.stderr)

    audit = AuditLog(policy.audit_path, enabled=not args.no_audit)
    settings = Settings(model=args.model, effort=args.effort, serious=args.serious, auto_approve=False)
    overlay = make_overlay(not args.no_overlay)
    brain = Brain(anthropic.Anthropic(), policy, audit, settings, Screen(), overlay, auto_look=not args.no_look)
    server = CompanionServer(brain, host=args.bind, port=args.port, tls=tls)
    audit.record("companion_start", model=args.model, policy=f"{policy.id}@{policy.version}", tls=bool(tls),
                 control=policy.tier_verdict("control").verdict, version=__version__)

    print(p.banner("happy", args.serious))
    print(p.dim(f"  companion · model {args.model} · screen={policy.tier_verdict('screen').verdict} · "
                f"control={policy.tier_verdict('control').verdict} · overlay={'on' if overlay.available else 'off'}"))
    print_pairing(server.pair_url(ip), fingerprint)
    if args.guard:
        brain.set_guard(True)

    stop = threading.Event()
    brain.start()
    threading.Thread(target=server.serve_forever, name="munchkin-http", daemon=True).start()
    try:
        overlay.run(stop)  # tkinter needs the main thread; NullOverlay just waits
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        brain.shutdown()
        server.shutdown()
        audit.record("companion_stop")
        print(p.pink(f"\n{p.FACES['sleepy']} {p.goodbye()}"))
    return 0


def cmd_tools(args, policy) -> int:
    print(_tool_table(policy))
    return 0


def cmd_policy(args, policy) -> int:
    print(_policy_summary(policy))
    return 0


def cmd_verify(args, policy) -> int:
    path = Path(args.path).expanduser() if args.path else policy.audit_path
    ok, n, msg = verify(path)
    print(("OK  " if ok else "FAIL  ") + f"{path}: {msg}")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="munchkin", description="Munchkin: a small, fuzzy, policy-gated SecOps agent (Basyrix).")
    ap.add_argument("--version", action="version", version=f"munchkin {__version__}")
    ap.add_argument("--policy", help="policy TOML (default: built-in fail-closed policy)")
    ap.add_argument("--model", default="claude-opus-5-5")
    ap.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--serious", action="store_true", help="no persona, plain output")
    ap.add_argument("--think", action="store_true", help="stream thinking summaries")
    ap.add_argument("--yes", "-y", action="store_true", help="auto-approve 'ask' tools (never overrides 'deny' or scope)")
    ap.add_argument("--no-audit", action="store_true", help="don't write the audit log")
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("chat", help="interactive chat (default)")
    a = sub.add_parser("ask", help="one-shot question; use '-' to read stdin")
    a.add_argument("prompt", nargs="*")
    r = sub.add_parser("run", help="run a single tool directly without the model, e.g. run decode_payload payload=-")
    r.add_argument("tool")
    r.add_argument("kv", nargs="*", help="key=value (JSON values allowed; '-' reads stdin)")
    sub.add_parser("tools", help="list tools and their policy verdicts")
    sub.add_parser("policy", help="show the active policy")
    c = sub.add_parser("companion", help="desk companion: phone face + screen watching/pointing/approved control")
    c.add_argument("--port", type=int, default=8765)
    c.add_argument("--bind", default="0.0.0.0", help="interface to listen on (default: all)")
    c.add_argument("--lan-host", help="host/IP the phone should use (default: auto-detected LAN IP)")
    c.add_argument("--http", action="store_true", help="plain HTTP (phone voice input will not work)")
    c.add_argument("--guard", action="store_true", help="start with guard mode on")
    c.add_argument("--no-look", action="store_true", help="don't attach a screenshot to each request")
    c.add_argument("--no-overlay", action="store_true", help="no paw overlay on the desktop")
    v = sub.add_parser("verify-audit", help="verify the hash chain of the audit log")
    v.add_argument("path", nargs="?")

    args = ap.parse_args(argv)
    try:
        policy = load_policy(args.policy)
    except (PolicyError, OSError, ValueError) as e:
        print(f"policy error: {e}", file=sys.stderr)
        return 2

    handlers = {
        None: cmd_chat, "chat": cmd_chat, "ask": cmd_ask, "run": cmd_run,
        "tools": cmd_tools, "policy": cmd_policy, "verify-audit": cmd_verify, "companion": cmd_companion,
    }
    try:
        return handlers[args.cmd](args, policy)
    except PolicyError as e:
        print(f"blocked by policy: {e}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
