#!/usr/bin/env python3
"""
Patch CAPE to apply browser-baseline signature exclusions at source.

The patch is intentionally scoped:
- URL tasks using browser packages get exclude_sigs from /opt/cape-tools.
- The signature runner removes only explicitly listed signature names.
- Existing client-supplied options are preserved.
"""

from __future__ import annotations

from pathlib import Path


CAPE_ROOT = Path("/opt/CAPEv2")
VIEWS = CAPE_ROOT / "web/apiv2/views.py"
PLUGINS = CAPE_ROOT / "lib/cuckoo/core/plugins.py"
BASELINE_ENV = "/opt/cape-tools/browser-baseline-exclusions.env"

VIEWS_HELPER = r'''

# BEGIN CAPE_BROWSER_BASELINE_EXCLUSIONS
def _cape_browser_baseline_sigs():
    """Return tightly scoped browser baseline signatures configured on this host."""
    env_path = "/opt/cape-tools/browser-baseline-exclusions.env"
    sigs = ""
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("CAPE_BROWSER_BASELINE_EXCLUDE_SIGS="):
                    sigs = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    except OSError:
        return ""
    return ",".join(sig for sig in sigs.split(",") if sig)


def _cape_append_option(options, key, value):
    if not value:
        return options or ""
    current = options or ""
    if f"{key}=" in current:
        return current
    return f"{current},{key}={value}" if current else f"{key}={value}"
# END CAPE_BROWSER_BASELINE_EXCLUSIONS
'''

VIEWS_APPLY = r'''

        # BEGIN CAPE_BROWSER_BASELINE_EXCLUSIONS
        if (package or "").lower() in {"chrome", "edge", "firefox"}:
            options = _cape_append_option(options, "cape_browser_baseline", "1")
        # END CAPE_BROWSER_BASELINE_EXCLUSIONS
'''

PLUGINS_HELPER = r'''

# BEGIN CAPE_BROWSER_BASELINE_EXCLUSIONS
def _cape_task_options(task, results=None):
    if isinstance(task, dict):
        return task.get("options", "")
    try:
        return task.get("options", "")
    except Exception:
        pass
    try:
        return task["options"]
    except Exception:
        pass
    value = getattr(task, "options", "")
    if value:
        return value
    if results:
        return (results.get("info", {}) or {}).get("options", "")
    return ""


def _cape_excluded_signature_names(task):
    """Read per-task signature exclusions from the task options string."""
    try:
        raw_options = _cape_task_options(task)
        parsed = raw_options if isinstance(raw_options, dict) else get_options(raw_options)
    except Exception:
        return set()
    if parsed and str(parsed.get("cape_browser_baseline", "")).lower() in {"1", "true", "yes", "on"}:
        raw = _cape_browser_baseline_sigs()
    else:
        raw = parsed.get("exclude_sigs", "") if parsed else ""
    return {sig.strip() for sig in str(raw).split(",") if sig.strip()}


def _cape_browser_baseline_sigs():
    env_path = "/opt/cape-tools/browser-baseline-exclusions.env"
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("CAPE_BROWSER_BASELINE_EXCLUDE_SIGS="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        return ""
    return ""


def _cape_filter_excluded_signatures(task, matched, results=None):
    excluded = _cape_excluded_signature_names(task)
    if not excluded and results:
        excluded = _cape_excluded_signature_names({"options": (results.get("info", {}) or {}).get("options", "")})
    if not excluded:
        return matched
    return [sig for sig in matched if sig.get("name") not in excluded]
# END CAPE_BROWSER_BASELINE_EXCLUSIONS
'''


def patch_once(path: Path, marker: str, inserter) -> bool:
    text = path.read_text(encoding="utf-8")
    if marker in text:
        return False
    updated = inserter(text)
    if updated == text:
        raise RuntimeError(f"Unable to patch {path}")
    backup = path.with_suffix(path.suffix + ".cape-browser-baseline.bak")
    if not backup.exists():
        backup.write_text(text, encoding="utf-8")
    path.write_text(updated, encoding="utf-8")
    return True


def replace_block(path: Path, block: str, occurrence: int = 1) -> bool:
    text = path.read_text(encoding="utf-8")
    start_marker = "# BEGIN CAPE_BROWSER_BASELINE_EXCLUSIONS"
    end_marker = "# END CAPE_BROWSER_BASELINE_EXCLUSIONS"
    start = -1
    search_from = 0
    for _ in range(occurrence):
        start = text.find(start_marker, search_from)
        if start == -1:
            return False
        search_from = start + len(start_marker)
    line_start = text.rfind("\n", 0, start) + 1
    end = text.find(end_marker, search_from)
    if end == -1:
        return False
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    else:
        line_end += 1
    updated = text[:line_start] + block.lstrip("\n") + text[line_end:]
    if updated == text:
        return False
    backup = path.with_suffix(path.suffix + ".cape-browser-baseline.bak")
    if not backup.exists():
        backup.write_text(text, encoding="utf-8")
    path.write_text(updated, encoding="utf-8")
    return True


def patch_views() -> bool:
    changed_helper = replace_block(VIEWS, VIEWS_HELPER, 1) or patch_once(
        VIEWS,
        "def _cape_browser_baseline_sigs",
        lambda text: text.replace("db: _Database = Database()\n", "db: _Database = Database()\n" + VIEWS_HELPER, 1),
    )
    changed_apply = replace_block(VIEWS, VIEWS_APPLY, 2) or patch_once(
        VIEWS,
        "cape_browser_baseline\", \"1\"",
        lambda text: text.replace("        for entry in task_machines:\n", VIEWS_APPLY + "\n        for entry in task_machines:\n", 1),
    )
    return changed_helper or changed_apply


def patch_plugins() -> bool:
    changed_helper = replace_block(PLUGINS, PLUGINS_HELPER, 1) or patch_once(
        PLUGINS,
        "def _cape_excluded_signature_names",
        lambda text: text.replace("banned_signatures = []\n", PLUGINS_HELPER + "\n\nbanned_signatures = []\n", 1),
    )
    changed_filter = patch_once(
        PLUGINS,
        "matched = _cape_filter_excluded_signatures(self.task, matched, self.results)",
        lambda text: text.replace(
            "        # Sort the matched signatures by their severity level.\n",
            "        matched = _cape_filter_excluded_signatures(self.task, matched, self.results)\n        self.results[\"signatures\"] = matched\n\n        # Sort the matched signatures by their severity level.\n",
            1,
        ),
    )
    if not changed_filter:
        text = PLUGINS.read_text(encoding="utf-8")
        old = "        matched = _cape_filter_excluded_signatures(self.task, matched)\n"
        new = ""
        if old in text:
            PLUGINS.write_text(text.replace(old, new, 1), encoding="utf-8")
            changed_filter = True
    text = PLUGINS.read_text(encoding="utf-8")
    old = "        matched = _cape_filter_excluded_signatures(self.task, matched, self.results)\n\n        # Sort the matched signatures by their severity level.\n"
    new = "        matched = _cape_filter_excluded_signatures(self.task, matched, self.results)\n        self.results[\"signatures\"] = matched\n\n        # Sort the matched signatures by their severity level.\n"
    if old in text:
        PLUGINS.write_text(text.replace(old, new, 1), encoding="utf-8")
        changed_filter = True
    return changed_helper or changed_filter


def main() -> None:
    changed = []
    if patch_views():
        changed.append(str(VIEWS))
    if patch_plugins():
        changed.append(str(PLUGINS))
    if changed:
        print("Patched CAPE browser baseline exclusions:")
        for item in changed:
            print(f"- {item}")
    else:
        print("CAPE browser baseline exclusion patch already present.")


if __name__ == "__main__":
    main()
