"""Munchkin's agent loop and the minion swarm.

One `Agent` class runs both Munchkin and its minions:
- Munchkin gets every tool plus `dispatch_minions`.
- A minion gets its role's tool subset, its own conversation, and no `dispatch_minions`
  (depth is capped at one, so minions cannot breed).
Every tool call, from anyone, goes through the same policy gate and audit log.
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Protocol

import anthropic

from . import persona
from .audit import AuditLog, sha256_text
from .policy import ALLOW, ASK, DENY, Decision, Policy
from .tools import Tool, ToolInputError, all_tools, clip, obj, validate

DEFAULT_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_STEPS = 40
MINION_REPORT_CHARS = 12_000


class UI(Protocol):
    def text(self, who: str, delta: str) -> None: ...
    def thinking(self, who: str, delta: str) -> None: ...
    def tool_start(self, who: str, tool: str, summary: str) -> None: ...
    def tool_end(self, who: str, tool: str, verdict: str, ok: bool, seconds: float) -> None: ...
    def approve(self, who: str, tool: str, summary: str, reason: str, context: dict | None = None) -> bool: ...
    def notice(self, who: str, message: str, level: str = "info") -> None: ...
    def turn_end(self, who: str) -> None: ...


class ComputerHandler(Protocol):
    """Executes members of the computer use toolset on a real (or fake) desktop."""

    def api_tool(self) -> dict: ...
    def tier_for(self, member: str) -> str: ...
    def describe(self, member: str, args: dict) -> str: ...
    def preview(self, member: str, args: dict) -> dict | None: ...
    def run(self, member: str, args: dict) -> tuple[list | str, str | None]: ...


class QuietUI:
    """UI that prints nothing and denies every approval. Used by tests and minion fallbacks."""

    def text(self, who, delta): pass
    def thinking(self, who, delta): pass
    def tool_start(self, who, tool, summary): pass
    def tool_end(self, who, tool, verdict, ok, seconds): pass
    def approve(self, who, tool, summary, reason, context=None): return False
    def notice(self, who, message, level="info"): pass
    def turn_end(self, who): pass


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read: int = 0
    cache_write: int = 0
    requests: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self, u) -> None:
        if u is None:
            return
        with self._lock:
            self.requests += 1
            self.input_tokens += getattr(u, "input_tokens", 0) or 0
            self.output_tokens += getattr(u, "output_tokens", 0) or 0
            self.cache_read += getattr(u, "cache_read_input_tokens", 0) or 0
            self.cache_write += getattr(u, "cache_creation_input_tokens", 0) or 0


@dataclass
class Settings:
    model: str = DEFAULT_MODEL
    effort: str = "high"
    max_tokens: int = 64_000
    serious: bool = False
    auto_approve: bool = False  # approves "ask" calls only; never overrides "deny"


class Agent:
    def __init__(
        self,
        client: anthropic.Anthropic,
        policy: Policy,
        audit: AuditLog,
        settings: Settings,
        ui: UI,
        *,
        name: str = "Munchkin",
        role: str | None = None,
        usage: Usage | None = None,
        extra_tools: list[Tool] | None = None,
        computer: "ComputerHandler | None" = None,
        system: str | None = None,
    ):
        self.client = client
        self.policy = policy
        self.audit = audit
        self.settings = settings
        self.ui = ui
        self.name = name
        self.role = role
        self.usage = usage or Usage()
        self.messages: list[dict] = []
        self._approval_lock = threading.Lock()
        self.cancel = threading.Event()  # set to stop the current turn at the next safe point
        self.computer = computer

        catalog = {t.name: t for t in all_tools()}
        if role is None:
            self.tools = dict(catalog)
            if policy.tier_verdict("swarm").verdict != DENY:
                swarm = self._swarm_tool()
                self.tools[swarm.name] = swarm
            self.system = persona.system_prompt(serious=settings.serious, swarm="dispatch_minions" in self.tools)
            wants_search = True
        else:
            spec = persona.MINION_ROLES[role]
            self.tools = {n: catalog[n] for n in spec["tools"]}
            self.system = persona.minion_prompt(name, role)
            wants_search = spec.get("web_search", False)

        for t in extra_tools or []:
            self.tools[t.name] = t
        if system is not None:
            self.system = system

        # Server-side tools cannot be approved per call, so only a plain "allow" enables them.
        self.web_search = wants_search and policy.tier_verdict("web_search").verdict == ALLOW

    # -- API -------------------------------------------------------------------------
    def _api_tools(self) -> list[dict]:
        defs = [t.to_api() for t in self.tools.values()]
        if self.web_search:
            defs.append({"type": "web_search_20260209", "name": "web_search", "max_uses": 5})
        if self.computer is not None:
            defs.append(self.computer.api_tool())
        return defs

    def _call(self):
        params = dict(
            model=self.settings.model,
            max_tokens=self.settings.max_tokens,
            system=self.system,
            tools=self._api_tools(),
            messages=self.messages,
            thinking={"type": "adaptive", "display": "summarized"},
            output_config={"effort": self.settings.effort},
            cache_control={"type": "ephemeral"},
            # On a safety decline, let the API retry on a suitable model inside the same call.
            betas=[FALLBACK_BETA],
            fallbacks="default",
        )
        with self.client.beta.messages.stream(**params) as stream:
            for event in stream:
                if event.type == "text":
                    self.ui.text(self.name, event.text)
                elif event.type == "thinking":
                    self.ui.thinking(self.name, event.thinking)
            msg = stream.get_final_message()
        self.usage.add(getattr(msg, "usage", None))
        return msg

    # -- loop ------------------------------------------------------------------------
    def ask(self, content) -> str:
        """Run one user turn to completion and return the final text.

        If the turn fails part-way (API error, Ctrl-C), the whole turn is dropped so the
        history never ends on a tool call without its result.
        """
        start = len(self.messages)
        try:
            return self._ask(content)
        except BaseException:
            del self.messages[start:]
            raise

    def _ask(self, content) -> str:
        self.cancel.clear()
        self.messages.append({"role": "user", "content": content})
        final_text = ""
        for _ in range(MAX_STEPS):
            if self.cancel.is_set():
                self.ui.notice(self.name, "stopped.", "warn")
                break
            msg = self._call()
            blocks = list(msg.content)
            text = "".join(b.text for b in blocks if b.type == "text")
            if text:
                final_text = text
            self._audit_server_tools(blocks)
            for b in blocks:
                if b.type == "fallback":
                    src = getattr(getattr(b, "from_", None), "model", "?")
                    dst = getattr(getattr(b, "to", None), "model", "?")
                    self.ui.notice(self.name, f"{src} declined; {dst} continued", "warn")

            if msg.stop_reason == "refusal":
                details = getattr(msg, "stop_details", None)
                cat = getattr(details, "category", None) if details else None
                self.audit.record("refusal", agent=self.name, category=cat)
                if blocks and not any(b.type == "tool_use" for b in blocks):
                    self.messages.append({"role": "assistant", "content": blocks})
                self.ui.notice(self.name, f"the model declined this request{f' ({cat})' if cat else ''}. Try rephrasing it as a defensive task.", "warn")
                break

            self.messages.append({"role": "assistant", "content": blocks})

            if msg.stop_reason == "pause_turn":
                continue  # server tool (web search) paused mid-turn; resend to resume

            tool_uses = [b for b in blocks if b.type == "tool_use"]
            if not tool_uses:
                if msg.stop_reason == "max_tokens":
                    self.ui.notice(self.name, "hit the output limit; ask me to continue.", "warn")
                break

            if msg.stop_reason == "max_tokens":
                # The last tool input was cut off mid-stream; don't run anything from this turn.
                results = [self._error(b.id, "Output limit reached while writing this tool call; input may be truncated. Retry with smaller input.") for b in tool_uses]
            else:
                results = self._run_tools(tool_uses)
            self.messages.append({"role": "user", "content": results})
        else:
            self.ui.notice(self.name, f"stopped after {MAX_STEPS} steps.", "warn")
        self.ui.turn_end(self.name)
        return final_text

    # -- tools -----------------------------------------------------------------------
    @staticmethod
    def _error(tool_use_id: str, message: str) -> dict:
        return {"type": "tool_result", "tool_use_id": tool_use_id, "content": message, "is_error": True}

    def _run_tools(self, tool_uses) -> list[dict]:
        if any(getattr(b, "toolset_name", None) == "computer" for b in tool_uses):
            return self._run_sequential(tool_uses)
        if self.cancel.is_set():
            return [self._error(b.id, "Not executed: stopped by the user.") for b in tool_uses]
        if len(tool_uses) == 1:
            return [self._run_one(tool_uses[0])]
        with ThreadPoolExecutor(max_workers=min(8, len(tool_uses))) as pool:
            return list(pool.map(self._run_one, tool_uses))  # map keeps order

    def _run_sequential(self, tool_uses) -> list[dict]:
        """Computer actions are a batch: run in order, stop at the first failure."""
        results: list[dict] = []
        failed: str | None = None
        for b in tool_uses:
            is_computer = getattr(b, "toolset_name", None) == "computer"
            if failed is None and self.cancel.is_set():
                failed = "Not executed: stopped by the user."
            if failed is not None:
                r = self._error(b.id, failed)
            elif is_computer:
                r = self._run_computer(b)
                if r.get("is_error"):
                    failed = "Not executed: an earlier computer action in this turn failed."
            else:
                r = self._run_one(b)
            if is_computer:
                r["toolset_name"] = "computer"
            results.append(r)
        return results

    def _run_computer(self, block) -> dict:
        member, args = block.name, block.input if isinstance(block.input, dict) else {}
        if self.computer is None:
            return self._error(block.id, "Computer use is not available.")
        tier = self.computer.tier_for(member)
        summary = self.computer.describe(member, args)
        decision = self.policy.tier_verdict(tier)
        approver = "policy"
        if decision.verdict == ASK:
            if self.settings.auto_approve:
                approver, decision = "auto-approve flag", Decision(ALLOW, decision.reason)
            else:
                with self._approval_lock:
                    ok = self.ui.approve(self.name, member, summary, decision.reason, self.computer.preview(member, args))
                approver = "human"
                decision = Decision(ALLOW if ok else DENY, decision.reason if ok else "declined by the human operator")
        self.ui.tool_start(self.name, member, summary)
        if decision.verdict != ALLOW:
            self.audit.record("computer_denied", agent=self.name, action=member, args=_redact_args(args), reason=decision.reason, approver=approver)
            self.ui.tool_end(self.name, member, "denied", False, 0.0)
            return self._error(block.id, f"Blocked by Basyrix policy: {decision.reason}. Do not retry this action another way.")
        t0 = time.monotonic()
        try:
            content, digest = self.computer.run(member, args)
            ok = True
        except Exception as e:
            content, digest, ok = f"{type(e).__name__}: {e}", None, False
        dt = time.monotonic() - t0
        self.audit.record("computer_action", agent=self.name, action=member, tier=tier, args=_redact_args(args),
                          approver=approver, ok=ok, seconds=round(dt, 3), image_sha256=digest)
        self.ui.tool_end(self.name, member, "allow", ok, dt)
        out = {"type": "tool_result", "tool_use_id": block.id, "content": content}
        if not ok:
            out["is_error"] = True
        return out

    def _run_one(self, block) -> dict:
        tool = self.tools.get(block.name)
        args = block.input
        if tool is None:
            return self._error(block.id, f"Unknown tool '{block.name}'.")
        if not isinstance(args, dict):
            return self._error(block.id, "Tool input was not a JSON object.")
        try:
            validate(tool.schema, args)
        except ToolInputError as e:
            self.audit.record("tool_invalid", agent=self.name, tool=tool.name, error=str(e))
            return self._error(block.id, f"Invalid input: {e}")

        summary = tool.describe(args) if tool.describe else persona.noise(tool.name)
        decision = tool.decide(self.policy, args)
        approver = "policy"
        if decision.verdict == ASK:
            if self.settings.auto_approve:
                approver, decision = "auto-approve flag", Decision(ALLOW, decision.reason)
            else:
                with self._approval_lock:
                    ok = self.ui.approve(self.name, tool.name, summary, decision.reason, None)
                approver = "human"
                decision = Decision(ALLOW if ok else DENY, decision.reason if ok else "declined by the human operator")

        self.ui.tool_start(self.name, tool.name, summary)
        if decision.verdict != ALLOW:
            self.audit.record("tool_denied", agent=self.name, tool=tool.name, args=_redact_args(args), reason=decision.reason, approver=approver)
            self.ui.tool_end(self.name, tool.name, "denied", False, 0.0)
            return self._error(block.id, f"Blocked by Basyrix policy: {decision.reason}. Do not retry this action another way.")

        t0 = time.monotonic()
        try:
            result = tool.func(self.policy, **args)
            ok = True
        except Exception as e:  # tool failures go back to the model, not up the stack
            result, ok = f"{type(e).__name__}: {e}", False
        dt = time.monotonic() - t0
        result = clip(result)
        self.audit.record(
            "tool_call", agent=self.name, tool=tool.name, args=_redact_args(args), verdict="allow",
            approver=approver, ok=ok, seconds=round(dt, 3), result_sha256=sha256_text(result), result_chars=len(result),
        )
        self.ui.tool_end(self.name, tool.name, "allow", ok, dt)
        out = {"type": "tool_result", "tool_use_id": block.id, "content": result}
        if not ok:
            out["is_error"] = True
        return out

    def _audit_server_tools(self, blocks) -> None:
        for b in blocks:
            if b.type == "server_tool_use":
                self.audit.record("server_tool", agent=self.name, tool=b.name, args=_redact_args(dict(b.input or {})))
                self.ui.tool_start(self.name, b.name, f"web search: {dict(b.input or {}).get('query', '')}")

    # -- swarm -----------------------------------------------------------------------
    def _swarm_tool(self) -> Tool:
        roles = sorted(persona.MINION_ROLES)
        schema = obj(
            {
                "minions": {
                    "type": "array",
                    "maxItems": self.policy.max_minions,
                    "description": f"One entry per minion, max {self.policy.max_minions}. They run in parallel.",
                    "items": obj(
                        {
                            "role": {"type": "string", "enum": roles},
                            "task": {"type": "string", "maxLength": 20_000, "description": "Complete, self-contained brief."},
                        },
                        ["role", "task"],
                    ),
                }
            },
            ["minions"],
        )
        return Tool(
            name="dispatch_minions",
            description=(
                "Hand independent sub-tasks to mini-Munchkin minions that work in parallel and report back. "
                "Roles: sniffer (logs), decoder (payloads/suspicious files), reviewer (code/config/secrets), "
                "intel (CVEs/dependencies/web research), prober (scoped headers/TLS/ports), scout (generalist). "
                "Minions don't see this conversation: each task must include every path, payload, id and host "
                "it needs. Returns each minion's report."
            ),
            schema=schema,
            tier="swarm",
            func=lambda policy, minions: self.dispatch(minions),
            describe=lambda a: f"dispatch {len(a.get('minions', []))} minion(s)",
        )

    def dispatch(self, minions: list[dict]) -> str:
        if not minions:
            return "No minions requested."
        crew = []
        for i, spec in enumerate(minions[: self.policy.max_minions]):
            name = persona.MINION_NAMES[i % len(persona.MINION_NAMES)]
            crew.append((f"{name}-the-{spec['role']}", spec["role"], spec["task"]))
        self.audit.record("swarm_dispatch", agent=self.name, minions=[{"name": n, "role": r, "task_sha256": sha256_text(t)} for n, r, t in crew])

        minion_settings = Settings(
            model=self.settings.model,
            effort=self.policy.minion_effort,
            max_tokens=32_000,
            serious=True,
            auto_approve=self.settings.auto_approve,
        )

        def run(member):
            name, role, task = member
            minion = Agent(self.client, self.policy, self.audit, minion_settings, self.ui, name=name, role=role, usage=self.usage)
            minion._approval_lock = self._approval_lock  # one approval prompt at a time across the swarm
            self.ui.notice(name, f"on it: {task[:90]}{'...' if len(task) > 90 else ''}")
            t0 = time.monotonic()
            try:
                report = minion.ask(task) or "(minion returned no text)"
                status = "done"
            except anthropic.APIError as e:
                report, status = f"API error: {e}", "failed"
            except Exception as e:
                report, status = f"{type(e).__name__}: {e}", "failed"
            dt = time.monotonic() - t0
            self.audit.record("minion_done", agent=name, role=role, status=status, seconds=round(dt, 1), report_sha256=sha256_text(report))
            self.ui.notice(name, f"{status} in {dt:.0f}s", "ok" if status == "done" else "warn")
            return {"minion": name, "role": role, "status": status, "report": clip(report, MINION_REPORT_CHARS)}

        with ThreadPoolExecutor(max_workers=len(crew)) as pool:
            reports = list(pool.map(run, crew))
        return json.dumps({"reports": reports}, indent=2, ensure_ascii=False)


def _redact_args(args: dict) -> dict:
    """Keep the audit log useful without storing whole payloads or pasted code."""
    out = {}
    for k, v in args.items():
        if isinstance(v, str) and len(v) > 300:
            out[k] = {"sha256": sha256_text(v), "chars": len(v), "head": v[:80]}
        elif k == "minions" and isinstance(v, list):
            out[k] = [{"role": m.get("role"), "task_chars": len(m.get("task", ""))} for m in v if isinstance(m, dict)]
        else:
            out[k] = v
    return out
