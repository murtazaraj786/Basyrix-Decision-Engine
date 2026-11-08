# syntax=docker/dockerfile:1
FROM node:26.13.0-bookworm@sha256:a546d3f8acd2af4382668a7e6acd3bc4418e6a27478373e3246f8162f5181509 AS build
WORKDIR /app
ENV PUPPETEER_SKIP_DOWNLOAD=true
COPY . .
RUN --mount=type=secret,id=proxy_ca \
    if [ -f /run/secrets/proxy_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/proxy_ca GIT_SSL_CAINFO=/run/secrets/proxy_ca; fi; \
    node prepare.mjs
WORKDIR /app/.upstream
RUN --mount=type=secret,id=proxy_ca \
    if [ -f /run/secrets/proxy_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/proxy_ca; fi; \
    npm ci --ignore-scripts --strict-ssl=true
RUN npm run build -- --config .basyrix/vite.config.mjs && rm -rf .git docs/media src/data/local_data/telegeography_submarine_cables
FROM node:26.13.0-bookworm-slim@sha256:add5c17c14752c54d2f3d519ec46a3815684d41c33f198bcb09fb998f7dcbf68
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=4173 NODE_USE_ENV_PROXY=1
COPY --from=build --chown=node:node /app/.upstream /app
USER node
EXPOSE 4173
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s CMD node -e "fetch('http://localhost:4173/').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"
CMD ["node", "node_modules/vite/bin/vite.js", "preview", "--config", ".basyrix/vite.config.mjs", "--host", "0.0.0.0", "--port", "4173", "--strictPort"]
