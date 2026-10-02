import copy
import threading
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from munchkin.audit import AuditLog
from munchkin.policy import load_policy

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def policy(monkeypatch):
    monkeypatch.chdir(FIXTURES.parent.parent)  # workspace root = munchkin/
    return load_policy()


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def text(t):
    return NS(type="text", text=t)


def tool_use(id_, name, input_):
    return NS(type="tool_use", id=id_, name=name, input=input_)


def message(*blocks, stop="end_turn"):
    if stop == "end_turn" and any(b.type == "tool_use" for b in blocks):
        stop = "tool_use"
    return NS(content=list(blocks), stop_reason=stop, stop_details=None,
              usage=NS(input_tokens=10, output_tokens=5, cache_read_input_tokens=0, cache_creation_input_tokens=0))


class _Stream:
    def __init__(self, msg):
        self.msg = msg

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def __iter__(self):
        for b in self.msg.content:
            if b.type == "text":
                yield NS(type="text", text=b.text)

    def get_final_message(self):
        return self.msg


class FakeClient:
    """Stands in for anthropic.Anthropic. `script(params) -> message` decides each reply."""

    def __init__(self, script):
        self.script = script
        self.calls = []
        self._lock = threading.Lock()
        self.beta = self
        self.messages = self

    def stream(self, **params):
        snap = dict(params, messages=copy.copy(params["messages"]))
        with self._lock:
            self.calls.append(snap)
        return _Stream(self.script(snap))
