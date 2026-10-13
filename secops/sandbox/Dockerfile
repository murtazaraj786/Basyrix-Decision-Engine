FROM node:26.11.1-bookworm-slim@sha256:86f07bc9c5dce4578cf37e5a418b7bfc7f817cda25cde66e2b66e95ed86c4567 AS base
WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci --ignore-scripts --omit=dev

COPY . .
EXPOSE 8080
CMD ["npm", "start"]
