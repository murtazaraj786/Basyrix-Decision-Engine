"""Tool registry.

Every tool declares a policy tier and a JSON schema. The agent validates model-supplied
input against the schema before anything runs (inputs are streamed eagerly, so a
truncated or malformed input must be caught here rather than trusted).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from ..policy import Decision, Policy

MAX_RESULT_CHARS = 24_000


class ToolInputError(ValueError):
    pass


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    schema: dict
    tier: str
    func: Callable[..., str]
    # Optional custom gate (e.g. recon checks the target against scope).
    gate: Callable[[Policy, dict], Decision] | None = None
    # One-line, human-readable summary of what a call will do, shown at approval time.
    describe: Callable[[dict], str] | None = None

    def to_api(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.schema,
            "eager_input_streaming": True,
        }

    def decide(self, policy: Policy, args: dict) -> Decision:
        if self.gate is not None:
            return self.gate(policy, args)
        return policy.tier_verdict(self.tier)


def obj(properties: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


_PY_TYPES = {
    "string": str,
    "integer": int,
    "boolean": bool,
    "array": list,
    "object": dict,
}


def validate(schema: dict, value: Any, path: str = "input") -> None:
    """Minimal JSON-schema check covering the subset our tool schemas use."""
    t = schema.get("type")
    if t:
        py = _PY_TYPES[t]
        if t == "integer" and isinstance(value, bool):
            raise ToolInputError(f"{path}: expected integer")
        if not isinstance(value, py):
            raise ToolInputError(f"{path}: expected {t}, got {type(value).__name__}")
    if "enum" in schema and value not in schema["enum"]:
        raise ToolInputError(f"{path}: must be one of {schema['enum']}")
    if t == "integer":
        if "minimum" in schema and value < schema["minimum"]:
            raise ToolInputError(f"{path}: must be >= {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise ToolInputError(f"{path}: must be <= {schema['maximum']}")
    if t == "string" and "maxLength" in schema and len(value) > schema["maxLength"]:
        raise ToolInputError(f"{path}: longer than {schema['maxLength']} characters")
    if t == "array":
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise ToolInputError(f"{path}: more than {schema['maxItems']} items")
        for i, item in enumerate(value):
            validate(schema.get("items", {}), item, f"{path}[{i}]")
    if t == "object":
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in value:
                raise ToolInputError(f"{path}: missing required field '{req}'")
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            if extra:
                raise ToolInputError(f"{path}: unexpected fields {sorted(extra)}")
        for k, v in value.items():
            if k in props:
                validate(props[k], v, f"{path}.{k}")


def clip(text: str, limit: int = MAX_RESULT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def all_tools() -> list[Tool]:
    from . import codescan, decode, files, iocs, logs, mitre, netintel, secrets, vulns

    tools: list[Tool] = []
    for mod in (iocs, decode, mitre, files, logs, codescan, secrets, vulns, netintel):
        tools.extend(mod.TOOLS)
    return tools
