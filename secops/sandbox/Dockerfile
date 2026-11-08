FROM node:26.13.0-bookworm-slim@sha256:add5c17c14752c54d2f3d519ec46a3815684d41c33f198bcb09fb998f7dcbf68 AS base
WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci --ignore-scripts --omit=dev

COPY . .
EXPOSE 8080
CMD ["npm", "start"]
