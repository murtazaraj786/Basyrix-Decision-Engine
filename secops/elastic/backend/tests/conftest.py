import os
import sys
from pathlib import Path

# Tests import `app.*` the same way uvicorn does with --app-dir backend.
BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# Never let a developer's real Elastic credentials or a live shipper thread
# leak into a test run.
os.environ.setdefault("SECOPS_SECURITY_LOG_TO_ELASTIC", "false")
os.environ.setdefault("SECOPS_SECURITY_LOG_TO_STDOUT", "false")
os.environ.setdefault("SECOPS_TI_SCHEDULER_ENABLED", "false")
