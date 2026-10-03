"""Terminal UI: streams Munchkin's words, shows minion activity, asks for approvals."""

from __future__ import annotations

import sys
import threading

from . import persona as p

MAIN = "Munchkin"


class TerminalUI:
    def __init__(self, serious: bool = False, show_thinking: bool = False):
        self.serious = serious
        self.show_thinking = show_thinking
        self._lock = threading.RLock()
        self._mid_text = False
        self._thinking_open = False

    def _out(self, s: str) -> None:
        sys.stdout.write(s)
        sys.stdout.flush()

    def _newline_if_needed(self) -> None:
        if self._mid_text or self._thinking_open:
            self._out("\n")
            self._mid_text = False
            self._thinking_open = False

    def _tag(self, who: str) -> str:
        if who == MAIN:
            return p.pink(f"{'' if self.serious else p.FACES['sniff'] + ' '}{who}")
        return p.lilac(f"  {'' if self.serious else p.FACES['minion'] + ' '}{who}")

    # -- streaming ----------------------------------------------------------------
    def text(self, who: str, delta: str) -> None:
        if who != MAIN:
            return  # minion prose is returned to Munchkin, not shown; their tool calls are
        with self._lock:
            if not self._mid_text:
                if self._thinking_open:
                    self._out("\n")
                    self._thinking_open = False
                self._out(f"\n{self._tag(who)} {p.dim('>')} ")
                self._mid_text = True
            self._out(delta)

    def thinking(self, who: str, delta: str) -> None:
        if who != MAIN or not delta:
            return
        with self._lock:
            if not self.show_thinking:
                if not self._thinking_open and not self._mid_text:
                    self._out(p.dim(f"  {'thinking' if self.serious else '*thinks very hard*'}..."))
                    self._thinking_open = True
                return
            if not self._thinking_open:
                self._newline_if_needed()
                self._out(p.dim("  thinking: "))
                self._thinking_open = True
            self._out(p.dim(delta))

    # -- tools --------------------------------------------------------------------
    def tool_start(self, who: str, tool: str, summary: str) -> None:
        with self._lock:
            self._newline_if_needed()
            if summary == p.noise(tool):
                summary = ""
            flavour = "" if self.serious else p.dim(f"  {p.noise(tool)}")
            self._out(f"{self._tag(who)} {p.mint('->')} {p.bold(tool)} {p.dim(summary)}{flavour}\n")

    def tool_end(self, who: str, tool: str, verdict: str, ok: bool, seconds: float) -> None:
        with self._lock:
            if verdict == "denied":
                self._out(f"{self._tag(who)} {p.red('x')} {tool} {p.red('blocked by policy')}\n")
            elif not ok:
                self._out(f"{self._tag(who)} {p.amber('!')} {tool} {p.amber('errored')} {p.dim(f'{seconds:.1f}s')}\n")

    def approve(self, who: str, tool: str, summary: str, reason: str, context: dict | None = None) -> bool:
        with self._lock:
            self._newline_if_needed()
            face = "" if self.serious else f"{p.FACES['alert']} "
            self._out(
                f"\n{p.amber(face + 'Approval needed')}  {p.bold(who)} wants to run {p.bold(tool)}\n"
                f"   {summary}\n   {p.dim('policy: ' + reason)}\n"
            )
            try:
                ans = input(p.amber("   Allow? [y/N] ")).strip().lower()
            except EOFError:
                ans = ""
            return ans in ("y", "yes")

    def notice(self, who: str, message: str, level: str = "info") -> None:
        colour = {"warn": p.amber, "ok": p.mint, "error": p.red}.get(level, p.dim)
        with self._lock:
            self._newline_if_needed()
            self._out(f"{self._tag(who)} {colour(message)}\n")

    def turn_end(self, who: str) -> None:
        if who != MAIN:
            return
        with self._lock:
            self._newline_if_needed()
