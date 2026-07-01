#!/usr/bin/env bash
set -euo pipefail

SOURCE_FILE="${1:-$(dirname "$0")/../custom-signatures/cape_browser_content.py}"
CAPE_CUSTOM_SIG_DIR="${CAPE_CUSTOM_SIG_DIR:-/opt/CAPEv2/custom/signatures}"
CAPE_SERVICE="${CAPE_SERVICE:-cape-processor}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script with sudo."
  exit 1
fi

install -d -m 0755 "$CAPE_CUSTOM_SIG_DIR"

if [ -f "$SOURCE_FILE" ]; then
  install -m 0644 "$SOURCE_FILE" "$CAPE_CUSTOM_SIG_DIR/cape_browser_content.py"
else
  cat >"$CAPE_CUSTOM_SIG_DIR/cape_browser_content.py" <<'PY'
from lib.cuckoo.common.abstracts import Signature

BROWSER_NAMES = ("chrome.exe", "msedge.exe", "firefox.exe")
SCRIPT_CHILDREN = ("powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe")
EXECUTABLE_SUFFIXES = (".exe", ".dll", ".msi", ".ps1", ".vbs", ".js", ".jse", ".hta", ".scr", ".bat", ".cmd")


def _lower(value):
    return str(value or "").lower()


def _walk_processes(nodes):
    for node in nodes or []:
        yield node
        for child in node.get("children", []) or []:
            yield from _walk_processes([child])


def _is_browser_node(node):
    name = _lower(node.get("process_name") or node.get("name"))
    module_path = _lower(node.get("module_path") or node.get("path"))
    return any(browser in name or browser in module_path for browser in BROWSER_NAMES)


def _is_browser_analysis(results):
    info = results.get("info", {}) or {}
    package = _lower(info.get("package"))
    if package in ("chrome", "edge", "firefox"):
        return True
    behavior = results.get("behavior", {}) or {}
    return any(_is_browser_node(node) for node in _walk_processes(behavior.get("processtree", [])))


def _network_http_entries(results):
    network = results.get("network", {}) or {}
    for key in ("http", "https", "http_ex"):
        for entry in network.get(key, []) or []:
            if isinstance(entry, dict):
                yield entry


def _entry_url(entry):
    parts = [entry.get("url"), entry.get("uri"), entry.get("path"), entry.get("host"), entry.get("request")]
    return " ".join(_lower(part) for part in parts if part)


class BrowserDownloadsExecutable(Signature):
    name = "cape_browser_downloads_executable"
    description = "Browser analysis downloaded an executable or script-like payload"
    severity = 3
    confidence = 85
    categories = ["browser", "downloader"]
    authors = ["SOC PoC"]
    minimum = "1.2"
    ttps = ["T1204.002", "T1105"]

    def run(self):
        if not _is_browser_analysis(self.results):
            return False
        for entry in _network_http_entries(self.results):
            url = _entry_url(entry)
            content_type = _lower(entry.get("content-type") or entry.get("content_type"))
            if any(suffix in url for suffix in EXECUTABLE_SUFFIXES):
                self.add_match(None, "url", url[:500])
            elif any(marker in content_type for marker in ("x-msdownload", "x-msdos-program", "application/octet-stream")):
                self.add_match(None, "content-type", content_type)
        return self.has_matches()


class BrowserSpawnsScriptInterpreter(Signature):
    name = "cape_browser_spawns_script_interpreter"
    description = "Browser process spawned a command or script interpreter"
    severity = 4
    confidence = 90
    categories = ["browser", "execution"]
    authors = ["SOC PoC"]
    minimum = "1.2"
    ttps = ["T1059", "T1204.002"]

    def run(self):
        behavior = self.results.get("behavior", {}) or {}
        for node in _walk_processes(behavior.get("processtree", [])):
            if not _is_browser_node(node):
                continue
            for child in node.get("children", []) or []:
                child_name = _lower(child.get("process_name") or child.get("name"))
                child_path = _lower(child.get("module_path") or child.get("path"))
                if any(proc in child_name or proc in child_path for proc in SCRIPT_CHILDREN):
                    self.add_match(None, "process", child_name or child_path)
        return self.has_matches()


class BrowserWritesExecutableToUserPath(Signature):
    name = "cape_browser_writes_executable_to_user_path"
    description = "Browser analysis wrote an executable or script-like file to a user/temp path"
    severity = 3
    confidence = 80
    categories = ["browser", "dropper"]
    authors = ["SOC PoC"]
    minimum = "1.2"
    ttps = ["T1105", "T1204.002"]

    def run(self):
        if not _is_browser_analysis(self.results):
            return False
        behavior = self.results.get("behavior", {}) or {}
        summary = behavior.get("summary", {}) or {}
        files = []
        for key in ("file_created", "file_written", "write_files"):
            files.extend(summary.get(key, []) or [])
        for path in files:
            lower_path = _lower(path)
            is_user_path = any(marker in lower_path for marker in ("\\users\\", "\\windows\\temp\\", "\\appdata\\local\\temp\\", "\\downloads\\"))
            if is_user_path and lower_path.endswith(EXECUTABLE_SUFFIXES):
                self.add_match(None, "file", str(path)[:500])
        return self.has_matches()


class BrowserPhishingHtmlIndicators(Signature):
    name = "cape_browser_phishing_html_indicators"
    description = "Browser/HTML analysis contains clustered phishing form indicators"
    severity = 2
    confidence = 80
    categories = ["browser", "phishing"]
    authors = ["SOC PoC"]
    minimum = "1.2"
    ttps = ["T1566.002", "T1056"]

    def run(self):
        if not _is_browser_analysis(self.results):
            return False
        target = self.results.get("target", {}) or {}
        file_info = target.get("file", {}) or {}
        strings = file_info.get("strings", []) or []
        body = " ".join(_lower(item) for item in strings)
        credential_terms = sum(term in body for term in ("password", "passwd", "username", "email", "login"))
        brand_terms = sum(term in body for term in ("microsoft", "office", "outlook", "onedrive", "sharepoint", "docusign"))
        form_terms = sum(term in body for term in ("<form", "action=", "signin", "sign in", "verify", "account"))
        if credential_terms >= 2 and form_terms >= 2:
            self.add_match(None, "html", "credential form indicators")
        if credential_terms >= 1 and brand_terms >= 1 and form_terms >= 1:
            self.add_match(None, "html", "brand credential lure indicators")
        return self.has_matches()
PY
fi

python3 -m py_compile "$CAPE_CUSTOM_SIG_DIR/cape_browser_content.py"

if systemctl list-unit-files "$CAPE_SERVICE.service" >/dev/null 2>&1; then
  systemctl restart "$CAPE_SERVICE" || true
fi

echo "Installed custom CAPE browser-content signatures:"
grep -E '^[[:space:]]+name = ' "$CAPE_CUSTOM_SIG_DIR/cape_browser_content.py"
