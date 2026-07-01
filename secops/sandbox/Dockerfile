FROM node:24-bookworm-slim AS base
WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci --omit=dev

COPY . .
EXPOSE 8080
CMD ["npm", "start"]
