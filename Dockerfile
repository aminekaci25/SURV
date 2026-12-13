# Network & CCTV Monitor — Node.js edition
FROM node:20-alpine

# ping + arp (busybox) and CA certificates for HTTPS webhooks (n8n, Telegram...)
RUN apk add --no-cache iputils ca-certificates tzdata

WORKDIR /app

# dependencies: none (zero-dependency app), but keep lockfile flow for future additions
COPY package.json package-lock.json ./
RUN npm ci --omit=dev || true

COPY server.mjs index.html ./

# persistent data (config, users, events, samples, secrets)
ENV NODE_ENV=production \
    PORT=3000 \
    DATA_DIR=/app/data \
    TZ=UTC

RUN mkdir -p /app/data
VOLUME ["/app/data"]
EXPOSE 3000

# ping requires CAP_NET_RAW: run with `docker run --cap-add NET_RAW` (recommended)
# or remove the next two lines to run as root instead.
# USER node

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:${PORT}/healthz || exit 1

CMD ["node", "server.mjs"]
