"""Tamper-evident, hash-chained audit log (JSONL).

Each record carries the SHA-256 of the previous record, so editing or deleting any
line breaks the chain from that point on. `munchkin verify-audit` walks it.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def _digest(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


class AuditLog:
    def __init__(self, path: Path, session_id: str | None = None, enabled: bool = True):
        self.path = path
        self.session_id = session_id or uuid.uuid4().hex[:12]
        self.enabled = enabled
        self._prev = GENESIS
        self._lock = threading.Lock()
        if enabled:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = None
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if not last:
            return GENESIS
        try:
            return json.loads(last)["hash"]
        except (ValueError, KeyError):
            return GENESIS

    def record(self, event: str, **fields) -> dict:
        with self._lock:
            return self._record(event, fields)

    def _record(self, event: str, fields: dict) -> dict:
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "session": self.session_id,
            "event": event,
            **fields,
            "prev": self._prev,
        }
        rec["hash"] = _digest(rec)
        if self.enabled:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
        self._prev = rec["hash"]
        return rec


def verify(path: Path) -> tuple[bool, int, str]:
    """Return (ok, records_checked, message)."""
    if not path.exists():
        return False, 0, f"{path} does not exist"
    prev = GENESIS
    n = 0
    with path.open("r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                return False, n, f"line {lineno}: not valid JSON"
            if rec.get("prev") != prev:
                return False, n, f"line {lineno}: chain broken (prev hash mismatch)"
            if rec.get("hash") != _digest(rec):
                return False, n, f"line {lineno}: record was modified (hash mismatch)"
            prev = rec["hash"]
            n += 1
    return True, n, f"{n} records, chain intact"
