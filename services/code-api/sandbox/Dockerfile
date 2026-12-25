# One builder session's workspace: Node, Python and git, with a small HTTP runner in front.
# Cloudflare Containers run linux/amd64. No credential of any kind is ever placed in this image.
FROM docker.io/library/node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214
RUN apt-get update \
  && apt-get install -y --no-install-recommends git ca-certificates python3 python3-pip python3-venv ripgrep make g++ tini \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /work /srv/base && chown node:node /work /srv/base
COPY runner.mjs /opt/runner/runner.mjs
USER node
WORKDIR /work
# HTTPS leaves through a Worker that re-signs it (src/worker.ts), so tools have to trust that CA.
ENV HOME=/home/node CI=1 \
  NODE_EXTRA_CA_CERTS=/etc/cloudflare/certs/cloudflare-containers-ca.crt \
  PIP_CERT=/etc/cloudflare/certs/cloudflare-containers-ca.crt \
  npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false PIP_BREAK_SYSTEM_PACKAGES=1
EXPOSE 8080
# tini collects the processes a command leaves behind.
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "/opt/runner/runner.mjs"]
