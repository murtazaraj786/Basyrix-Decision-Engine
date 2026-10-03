"""Policy-as-code gate for Munchkin tools.

Fail-closed: anything not explicitly granted is denied.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

ALLOW, ASK, DENY = "allow", "ask", "deny"
_VALID = {ALLOW, ASK, DENY}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Decision:
    verdict: str  # allow | ask | deny
    reason: str

    @property
    def allowed(self) -> bool:
        return self.verdict == ALLOW


@dataclass
class Policy:
    id: str
    version: str
    tiers: dict[str, str]
    roots: list[Path]
    max_file_bytes: int
    allowed_targets: list[str]
    allowed_ports: set[int]
    max_ports_per_call: int
    audit_path: Path
    max_minions: int = 6
    minion_effort: str = "medium"
    guard_interval: int = 20
    guard_effort: str = "low"
    approval_timeout: int = 90
    source: str = "<default>"
    _networks: list = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        nets = []
        for t in self.allowed_targets:
            try:
                nets.append(ipaddress.ip_network(t, strict=False))
            except ValueError:
                continue
        self._networks = nets

    # -- tiers ---------------------------------------------------------------
    def tier_verdict(self, tier: str) -> Decision:
        verdict = self.tiers.get(tier)
        if verdict is None:
            return Decision(DENY, f"tier '{tier}' is not granted by policy (fail-closed)")
        return Decision(verdict, f"tier '{tier}' = {verdict}")

    # -- filesystem ----------------------------------------------------------
    def resolve_path(self, raw: str) -> Path:
        """Resolve a user/model-supplied path and confine it to workspace roots."""
        if not raw or "\x00" in raw:
            raise PolicyError("empty or invalid path")
        p = Path(os.path.expanduser(raw))
        if not p.is_absolute():
            p = Path.cwd() / p
        p = p.resolve()
        for root in self.roots:
            if p == root or root in p.parents:
                return p
        roots = ", ".join(str(r) for r in self.roots)
        raise PolicyError(f"path '{p}' is outside the workspace roots ({roots})")

    # -- network scope -------------------------------------------------------
    def target_in_scope(self, host: str) -> bool:
        host = host.strip().lower().rstrip(".")
        if not host:
            return False
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            ip = None
        if ip is not None:
            return any(ip in n for n in self._networks) or host in self.allowed_targets
        for pattern in self.allowed_targets:
            pattern = pattern.lower()
            if pattern == host:
                return True
            if pattern.startswith("*.") and fnmatch.fnmatch(host, pattern):
                return True
        return False

    def gate_recon(self, host: str, ports: list[int] | None = None) -> Decision:
        base = self.tier_verdict("recon")
        if base.verdict == DENY:
            return base
        if not self.target_in_scope(host):
            return Decision(DENY, f"'{host}' is not in [scope].allowed_targets")
        if ports is not None:
            bad = [p for p in ports if p not in self.allowed_ports]
            if bad:
                return Decision(DENY, f"ports {bad} are not in [scope].allowed_ports")
            if len(ports) > self.max_ports_per_call:
                return Decision(DENY, f"{len(ports)} ports exceeds max_ports_per_call={self.max_ports_per_call}")
        return Decision(base.verdict, f"'{host}' in scope; {base.reason}")


def _load_raw(path: str | None) -> tuple[dict, str]:
    if path:
        with open(path, "rb") as f:
            return tomllib.load(f), path
    text = resources.files("munchkin").joinpath("default.policy.toml").read_text("utf-8")
    return tomllib.loads(text), "<default>"


def load_policy(path: str | None = None) -> Policy:
    raw, source = _load_raw(path)
    meta = raw.get("policy", {})
    tiers = {str(k): str(v).lower() for k, v in raw.get("tiers", {}).items()}
    bad = {k: v for k, v in tiers.items() if v not in _VALID}
    if bad:
        raise PolicyError(f"invalid tier verdicts {bad}; use allow/ask/deny")

    ws = raw.get("workspace", {})
    roots = []
    for r in ws.get("roots", []):
        rp = Path(os.path.expanduser(str(r)))
        roots.append((rp if rp.is_absolute() else Path.cwd() / rp).resolve())

    scope = raw.get("scope", {})
    audit = raw.get("audit", {})
    swarm = raw.get("swarm", {})
    comp = raw.get("companion", {})
    return Policy(
        id=str(meta.get("id", "unnamed")),
        version=str(meta.get("version", "0")),
        tiers=tiers,
        roots=roots,
        max_file_bytes=int(ws.get("max_file_bytes", 25_000_000)),
        allowed_targets=[str(t).lower() for t in scope.get("allowed_targets", [])],
        allowed_ports={int(p) for p in scope.get("allowed_ports", [])},
        max_ports_per_call=int(scope.get("max_ports_per_call", 16)),
        audit_path=Path(os.path.expanduser(str(audit.get("path", "~/.munchkin/audit.jsonl")))),
        max_minions=max(1, min(int(swarm.get("max_minions", 6)), 16)),
        minion_effort=str(swarm.get("minion_effort", "medium")),
        guard_interval=max(5, int(comp.get("guard_interval", 20))),
        guard_effort=str(comp.get("guard_effort", "low")),
        approval_timeout=max(10, min(int(comp.get("approval_timeout", 90)), 600)),
        source=source,
    )
