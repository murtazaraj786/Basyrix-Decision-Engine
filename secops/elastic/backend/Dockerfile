# Basyrix SecOps Elastic service.
#
# Built by Wrangler for Cloudflare Containers (see ../cf/wrangler.toml) and
# usable as a plain container image anywhere else.

FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Containers reach this port through the Worker's Container binding.
EXPOSE 8080

# The service holds no secrets on disk and needs no write access to its own
# code, so it runs unprivileged.
RUN useradd --create-home --uid 10001 secops
USER secops

# Single worker on purpose: the audit-log shipper and any in-process scheduler
# are per-process, and multiple workers would duplicate them.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1"]
