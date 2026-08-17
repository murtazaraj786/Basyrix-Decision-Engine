#!/usr/bin/env python3
"""Apply the Basyrix SecOps Elastic configuration to a running stack.

Everything this script pushes lives next to it as JSON/NDJSON, so the Elastic
side of the platform is versioned in git rather than clicked together in Kibana:

  ilm/                 index lifecycle policies
  component-templates/ shared ECS mappings
  index-templates/     index/data stream templates
  kibana/              data views and dashboards (saved object NDJSON)
  detection-rules/     Elastic Security detection rules (NDJSON)

The script is idempotent - re-running it overwrites the managed objects and
leaves analyst-created content alone.

Usage:
    python infrastructure/elastic/provision.py
    python infrastructure/elastic/provision.py --skip-rules

Configuration comes from the environment:
    ELASTIC_URL       default http://localhost:9200
    KIBANA_URL        default http://localhost:5601
    ELASTIC_API_KEY   base64 "id:api_key" value (preferred), or
    ELASTIC_USERNAME  default elastic
    ELASTIC_PASSWORD  default changeme-local-dev
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

ELASTIC_URL = os.getenv("ELASTIC_URL", "http://localhost:9200").rstrip("/")
KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601").rstrip("/")
ELASTIC_API_KEY = os.getenv("ELASTIC_API_KEY", "").strip()
ELASTIC_USERNAME = os.getenv("ELASTIC_USERNAME", "elastic")
ELASTIC_PASSWORD = os.getenv("ELASTIC_PASSWORD", "changeme-local-dev")
VERIFY_TLS = os.getenv("ELASTIC_VERIFY_TLS", "true").strip().lower() in {"1", "true", "yes", "on"}

MANAGED_INDICES = ("secops-threat-intel", "secops-alerts")


class ProvisionError(RuntimeError):
    pass


def _ssl_context() -> ssl.SSLContext | None:
    if VERIFY_TLS:
        return None
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _auth_header() -> dict[str, str]:
    if ELASTIC_API_KEY:
        return {"Authorization": f"ApiKey {ELASTIC_API_KEY}"}
    import base64

    raw = f"{ELASTIC_USERNAME}:{ELASTIC_PASSWORD}".encode()
    return {"Authorization": f"Basic {base64.b64encode(raw).decode()}"}


def request(
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> tuple[int, str]:
    all_headers = _auth_header()
    all_headers.update(headers or {})

    req = urllib.request.Request(url, data=body, method=method, headers=all_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as response:
            return response.status, response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except urllib.error.URLError as exc:
        raise ProvisionError(f"{method} {url} failed: {exc.reason}") from exc


def request_json(method: str, url: str, payload: dict | None = None, headers: dict | None = None) -> tuple[int, str]:
    body = json.dumps(payload).encode() if payload is not None else None
    merged = {"Content-Type": "application/json"}
    merged.update(headers or {})
    return request(method, url, body=body, headers=merged)


def multipart_body(file_name: str, file_bytes: bytes) -> tuple[bytes, str]:
    boundary = f"----socmonitor{uuid.uuid4().hex}"
    parts = [
        f"--{boundary}\r\n".encode(),
        f'Content-Disposition: form-data; name="file"; filename="{file_name}"\r\n'.encode(),
        b"Content-Type: application/ndjson\r\n\r\n",
        file_bytes,
        f"\r\n--{boundary}--\r\n".encode(),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def wait_for(url: str, label: str, attempts: int = 60, delay: float = 5.0, headers: dict | None = None) -> None:
    print(f"  waiting for {label} at {url}")
    for attempt in range(1, attempts + 1):
        try:
            status, _ = request("GET", url, headers=headers)
            if 200 <= status < 300:
                print(f"  {label} is ready")
                return
        except ProvisionError:
            pass
        if attempt % 6 == 0:
            print(f"  still waiting for {label} ({attempt * delay:.0f}s)")
        time.sleep(delay)
    raise ProvisionError(f"{label} did not become ready at {url}")


def load_json_files(directory: Path) -> list[tuple[str, dict]]:
    """Load managed objects, taking the name from `_name` rather than the file.

    Filenames are deliberately left alone - other tooling references them - so
    the object name is carried inside the document. Without this, a template
    file called `soc-alerts.json` would be registered as `soc-alerts` while its
    `composed_of` pointed at `secops-*` component templates, and creation would
    fail on a missing component template.
    """
    if not directory.is_dir():
        return []
    results = []
    for path in sorted(directory.glob("*.json")):
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        # `_name` is metadata for this script; Elasticsearch must not see it.
        name = payload.pop("_name", path.stem)
        results.append((name, payload))
    return results


def ok(status: int) -> bool:
    return 200 <= status < 300


def apply_ilm_policies() -> None:
    policies = load_json_files(BASE_DIR / "ilm")
    if not policies:
        return
    print("\n== ILM policies ==")
    for name, payload in policies:
        status, text = request_json("PUT", f"{ELASTIC_URL}/_ilm/policy/{name}", payload)
        print(f"  {'ok ' if ok(status) else 'FAIL'} {name} ({status})")
        if not ok(status):
            print(f"       {text[:400]}")


def apply_component_templates() -> None:
    templates = load_json_files(BASE_DIR / "component-templates")
    print("\n== Component templates ==")
    for name, payload in templates:
        status, text = request_json("PUT", f"{ELASTIC_URL}/_component_template/{name}", payload)
        print(f"  {'ok ' if ok(status) else 'FAIL'} {name} ({status})")
        if not ok(status):
            print(f"       {text[:400]}")


def apply_index_templates() -> None:
    templates = load_json_files(BASE_DIR / "index-templates")
    print("\n== Index templates ==")
    for name, payload in templates:
        status, text = request_json("PUT", f"{ELASTIC_URL}/_index_template/{name}", payload)
        print(f"  {'ok ' if ok(status) else 'FAIL'} {name} ({status})")
        if not ok(status):
            print(f"       {text[:400]}")


def create_managed_indices() -> None:
    print("\n== Managed indices ==")
    for index in MANAGED_INDICES:
        status, _ = request("HEAD", f"{ELASTIC_URL}/{index}")
        if status == 200:
            print(f"  ok  {index} (already exists)")
            continue
        status, text = request_json("PUT", f"{ELASTIC_URL}/{index}", {})
        print(f"  {'ok ' if ok(status) else 'FAIL'} {index} created ({status})")
        if not ok(status):
            print(f"       {text[:400]}")


def configure_security_solution_settings() -> None:
    """Point Elastic Security at the SOC indices.

    These used to be kibana.yml keys. In Kibana 8.x they are advanced (UI)
    settings, and leaving them in kibana.yml makes Kibana refuse to start, so
    they are applied through the settings API after startup instead.
    """
    print("\n== Elastic Security defaults ==")
    payload = {
        "changes": {
            "securitySolution:defaultIndex": [
                "apm-*-transaction*",
                "traces-apm*",
                "auditbeat-*",
                "endgame-*",
                "filebeat-*",
                "logs-*",
                "packetbeat-*",
                "winlogbeat-*",
                "secops-alerts*",
            ],
            "securitySolution:defaultThreatIndex": [
                "logs-ti_*",
                "secops-threat-intel*",
            ],
        }
    }

    status, text = request_json(
        "POST",
        f"{KIBANA_URL}/api/kibana/settings",
        payload,
        {"kbn-xsrf": "basyrix-secops"},
    )
    if ok(status):
        print("  ok  default index and threat index configured")
    else:
        print(f"  FAIL security solution settings ({status})")
        print(f"       {text[:400]}")


def import_saved_objects() -> None:
    path = BASE_DIR / "kibana" / "soc-saved-objects.ndjson"
    print("\n== Kibana saved objects ==")
    if not path.is_file():
        print(f"  FAIL saved object file missing: {path}")
        return
    body, content_type = multipart_body(path.name, path.read_bytes())
    status, text = request(
        "POST",
        f"{KIBANA_URL}/api/saved_objects/_import?overwrite=true",
        body=body,
        headers={"Content-Type": content_type, "kbn-xsrf": "basyrix-secops"},
    )

    if not ok(status):
        print(f"  FAIL saved object import ({status})")
        print(f"       {text[:800]}")
        return

    try:
        result = json.loads(text)
    except json.JSONDecodeError:
        print(f"  ok  import returned non-JSON body ({status})")
        return

    print(f"  ok  imported {result.get('successCount', 0)} objects")
    for error in result.get("errors", []) or []:
        print(f"  FAIL {error.get('type')}:{error.get('id')} -> {json.dumps(error.get('error'))[:300]}")


def initialise_detection_engine() -> None:
    status, text = request_json("POST", f"{KIBANA_URL}/api/detection_engine/index", None, {"kbn-xsrf": "basyrix-secops"})
    if ok(status):
        print("  ok  detection engine signals index ready")
    elif status == 409:
        print("  ok  detection engine signals index already present")
    else:
        print(f"  note detection engine init returned {status}: {text[:200]}")


def import_detection_rules() -> None:
    path = BASE_DIR / "detection-rules" / "soc-detection-rules.ndjson"
    print("\n== Detection rules ==")
    if not path.is_file():
        print(f"  FAIL detection rule file missing: {path}")
        return
    initialise_detection_engine()

    body, content_type = multipart_body(path.name, path.read_bytes())
    status, text = request(
        "POST",
        f"{KIBANA_URL}/api/detection_engine/rules/_import?overwrite=true",
        body=body,
        headers={"Content-Type": content_type, "kbn-xsrf": "basyrix-secops"},
    )

    if not ok(status):
        print(f"  FAIL rule import ({status})")
        print(f"       {text[:800]}")
        return

    try:
        result = json.loads(text)
    except json.JSONDecodeError:
        print(f"  ok  rule import returned non-JSON body ({status})")
        return

    print(f"  ok  {result.get('success_count', 0)} rules imported")
    for error in result.get("errors", []) or []:
        message = error.get("error", {}).get("message", "")
        print(f"  FAIL {error.get('rule_id')}: {message[:300]}")
        if "license" in message.lower():
            print("       (indicator match rules need a Platinum or trial licence)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision the Basyrix SecOps Elastic configuration")
    parser.add_argument("--skip-rules", action="store_true", help="skip detection rule import")
    parser.add_argument("--skip-kibana", action="store_true", help="skip all Kibana work (templates only)")
    args = parser.parse_args()

    print(f"Elasticsearch : {ELASTIC_URL}")
    print(f"Kibana        : {KIBANA_URL}")
    print(f"Auth          : {'API key' if ELASTIC_API_KEY else f'basic ({ELASTIC_USERNAME})'}\n")

    try:
        wait_for(f"{ELASTIC_URL}/_cluster/health?wait_for_status=yellow&timeout=5s", "Elasticsearch")
        apply_ilm_policies()
        apply_component_templates()
        apply_index_templates()
        create_managed_indices()

        if not args.skip_kibana:
            wait_for(f"{KIBANA_URL}/api/status", "Kibana", headers={"kbn-xsrf": "basyrix-secops"})
            configure_security_solution_settings()
            import_saved_objects()
            if not args.skip_rules:
                import_detection_rules()
    except ProvisionError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1

    print("\nProvisioning complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
