"""Parity guard between the two implementations of the SecOps data plane.

The same feed catalogue exists twice: here in Python (self-hosted, writes to
Elasticsearch) and in TypeScript at services/secops-intel-api (serverless,
writes to D1). Both are intentional - one runs on your own infrastructure with
a full Elastic SIEM, the other runs on Cloudflare with no infrastructure.

Two copies drift. This test fails when they do, which is cheaper than
discovering months later that a feed was only ever enabled on one path.

It parses the TypeScript source with regexes rather than executing it, because
the Python test suite should not need a Node toolchain to run.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.services.threat_intel import FEEDS

# tests -> backend -> elastic -> secops -> repo root
REPO_ROOT = Path(__file__).resolve().parents[4]
TS_FEEDS = REPO_ROOT / "services" / "secops-intel-api" / "src" / "feeds.ts"

# Present only in the Python service: a curated offline seed used for demos and
# air-gapped labs, built inline rather than fetched, so it is not a feed.
PYTHON_ONLY = {"SOC Curated"}


def parse_typescript_catalogue() -> dict[str, dict[str, str]]:
    """Extract name -> {indicatorType, threatLevel, confidence} from feeds.ts."""
    source = TS_FEEDS.read_text(encoding="utf-8")

    # Each entry is an object literal inside the exported FEEDS array.
    start = source.index("export const FEEDS")
    catalogue: dict[str, dict[str, str]] = {}

    for block in re.split(r"\n  \{", source[start:]):
        name = re.search(r'name:\s*"([^"]+)"', block)
        if not name:
            continue
        entry = {}
        for field, pattern in (
            ("indicator_type", r'indicatorType:\s*"([^"]+)"'),
            ("threat_level", r'threatLevel:\s*"([^"]+)"'),
            ("confidence", r'confidence:\s*"([^"]+)"'),
        ):
            match = re.search(pattern, block)
            if match:
                entry[field] = match.group(1)
        catalogue[name.group(1)] = entry

    return catalogue


@pytest.fixture(scope="module")
def typescript_catalogue() -> dict[str, dict[str, str]]:
    if not TS_FEEDS.is_file():
        pytest.skip(f"TypeScript catalogue not found at {TS_FEEDS}")
    return parse_typescript_catalogue()


def test_typescript_catalogue_is_parseable(typescript_catalogue):
    assert len(typescript_catalogue) > 10, "parser found too few feeds; feeds.ts shape may have changed"


def test_no_feed_is_missing_from_either_side(typescript_catalogue):
    python_names = {feed.name for feed in FEEDS} - PYTHON_ONLY
    ts_names = set(typescript_catalogue)

    missing_from_ts = python_names - ts_names
    missing_from_python = ts_names - python_names

    assert not missing_from_ts, (
        f"feeds present in Python but not TypeScript: {sorted(missing_from_ts)}. "
        "Add them to services/secops-intel-api/src/feeds.ts or list them in PYTHON_ONLY."
    )
    assert not missing_from_python, (
        f"feeds present in TypeScript but not Python: {sorted(missing_from_python)}."
    )


@pytest.mark.parametrize("feed", [f for f in FEEDS if f.name not in PYTHON_ONLY], ids=lambda f: f.name)
def test_feed_metadata_matches(feed, typescript_catalogue):
    """Threat level and confidence drive scoring, so a mismatch changes triage."""
    ts = typescript_catalogue.get(feed.name)
    if ts is None:
        pytest.skip("absence is covered by test_no_feed_is_missing_from_either_side")

    assert ts.get("threat_level") == feed.threat_level, f"{feed.name} threat level differs"
    assert ts.get("confidence") == feed.confidence, f"{feed.name} confidence differs"

    # Python spells IP feeds "ipv4-addr" and the auto-detect type "auto"; the
    # TypeScript union uses the same strings, so these compare directly.
    assert ts.get("indicator_type") == feed.indicator_type, f"{feed.name} indicator type differs"
