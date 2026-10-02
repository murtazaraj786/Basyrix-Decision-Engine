"""Layered payload decoding (base64, hex, URL, PowerShell -EncodedCommand, gzip/deflate, XOR brute)."""

from __future__ import annotations

import base64
import binascii
import gzip
import json
import re
import urllib.parse
import zlib

from . import Tool, clip, obj

_B64 = re.compile(r"^[A-Za-z0-9+/=\s]+$")
_B64URL = re.compile(r"^[A-Za-z0-9_\-=\s]+$")
_HEX = re.compile(r"^(?:0x)?(?:[0-9a-fA-F]{2}[\s:\\x,]*)+$")


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


def _as_text(data: bytes) -> str | None:
    # PowerShell -enc payloads are UTF-16LE
    if len(data) >= 4 and data[1::2].count(0) > len(data) // 4:
        try:
            t = data.decode("utf-16-le")
            if printable_ratio(t.encode("utf-8", "ignore")) > 0.85:
                return t
        except UnicodeDecodeError:
            pass
    if printable_ratio(data) > 0.85:
        return data.decode("utf-8", "replace")
    return None


def _try_layer(s: str) -> tuple[str, bytes] | None:
    stripped = s.strip()
    compact = re.sub(r"\s+", "", stripped)
    if "%" in stripped and re.search(r"%[0-9a-fA-F]{2}", stripped):
        out = urllib.parse.unquote_to_bytes(stripped)
        if out != stripped.encode():
            return "url", out
    if len(compact) >= 8 and _HEX.match(stripped):
        h = re.sub(r"0x|\\x|[\s:,]", "", stripped)
        if len(h) % 2 == 0:
            try:
                return "hex", bytes.fromhex(h)
            except ValueError:
                pass
    spaced = bool(re.search(r"[ \t]", stripped))  # real base64 only wraps with newlines
    if len(compact) >= 8 and not spaced and _B64.match(stripped):
        try:
            return "base64", base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
        except (binascii.Error, ValueError):
            pass
    if len(compact) >= 8 and not spaced and _B64URL.match(stripped):
        try:
            return "base64url", base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4))
        except (binascii.Error, ValueError):
            pass
    return None


def _decompress(data: bytes) -> tuple[str, bytes] | None:
    if data[:2] == b"\x1f\x8b":
        try:
            return "gzip", gzip.decompress(data)
        except OSError:
            return None
    for wbits, name in ((15, "zlib"), (-15, "raw-deflate")):
        try:
            return name, zlib.decompress(data, wbits)
        except zlib.error:
            continue
    return None


_COMMON = set(b" etaoinshrdlucmETAOINSHRDLU/.:\\")


def _english_score(data: bytes) -> float:
    """Share of bytes that are spaces or the most frequent letters/path chars."""
    return sum(1 for b in data if b in _COMMON) / max(len(data), 1)


def xor_bruteforce(data: bytes, top: int = 3) -> list[dict]:
    scored = []
    for key in range(1, 256):
        out = bytes(b ^ key for b in data[:4096])
        r = printable_ratio(out)
        if r > 0.9:
            scored.append({"key": f"0x{key:02x}", "printable": round(r, 3), "score": round(_english_score(out), 3),
                           "preview": out[:200].decode("latin-1")})
    return sorted(scored, key=lambda d: (-d["printable"], -d["score"]))[:top]


_EMBEDDED = re.compile(r"""['"]([A-Za-z0-9+/]{40,}={0,2})['"]""")


def decode_layers(payload: str, max_layers: int = 8) -> dict:
    layers = []
    stages: list[str] = []
    current: str = payload
    raw: bytes | None = None
    for _ in range(max_layers):
        # Pull the argument out of `powershell -enc <b64>` style command lines.
        m = re.search(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})", current, re.I)
        if m:
            current = m.group(1)
            layers.append({"layer": "powershell-encodedcommand-arg"})
        step = _try_layer(current)
        if step is None:
            # A decoded script often carries the next stage as a quoted base64 literal.
            emb = _EMBEDDED.search(current)
            if not emb or not stages:
                break
            layers.append({"layer": "embedded-base64-literal"})
            step = _try_layer(emb.group(1))
            if step is None:
                break
        name, raw = step
        comp = _decompress(raw)
        if comp:
            layers.append({"layer": name})
            name, raw = comp
        text = _as_text(raw)
        if text is None and stages and not comp:
            # Readable text "decoded" into noise: it was never encoded. Keep the readable stage.
            raw = None
            break
        layers.append({"layer": name, "bytes": len(raw), "printable": round(printable_ratio(raw), 3)})
        if text is None:
            break
        if text == current:
            break
        current = text
        stages.append(text)
        raw = None

    result: dict = {"layers": layers, "stages": [s[:4000] for s in stages[:-1]], "decoded": current if raw is None else None}
    if raw is not None:
        result["decoded_hex_preview"] = raw[:256].hex()
        result["xor_candidates"] = xor_bruteforce(raw)
    return result


def analyze_payload(payload: str, max_layers: int = 8) -> dict:
    """Decode, then run IOC extraction and behaviour indicators over the final layer."""
    from .files import SUSPICIOUS
    from .iocs import extract

    result = decode_layers(payload, max_layers)
    final = "\n".join([payload, *result["stages"], result.get("decoded") or ""])
    result["iocs"] = extract(final)
    result["behaviour"] = [
        {"indicator": label, "sample": m.group(0)[:160]}
        for pattern, label in SUSPICIOUS
        if (m := re.search(pattern, final))
    ]
    return result


def decode_payload(policy, payload: str, max_layers: int = 8) -> str:
    return clip(json.dumps(analyze_payload(payload, max_layers), indent=2, ensure_ascii=False))


TOOLS = [
    Tool(
        name="decode_payload",
        description=(
            "Peel obfuscation layers off a suspicious string: URL-encoding, hex, base64/base64url, "
            "PowerShell -EncodedCommand (UTF-16LE), gzip/zlib/raw-deflate. Decodes repeatedly up to "
            "max_layers, then extracts IOCs and behaviour indicators (download cradles, AMSI bypass, injection "
            "APIs, persistence, reverse shells) from the result. If the final layer is binary it returns a hex "
            "preview plus single-byte XOR key candidates. Never executes anything."
        ),
        schema=obj(
            {
                "payload": {"type": "string", "description": "The encoded string or full command line.", "maxLength": 5_000_000},
                "max_layers": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            ["payload"],
        ),
        tier="passive",
        func=decode_payload,
    )
]
