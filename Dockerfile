FROM node:20-alpine
RUN apk add --no-cache iputils
WORKDIR /app
COPY package.json server.mjs qrlib.cjs index.html ./
ENV NODE_ENV=production
EXPOSE 3300
VOLUME /app/data
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:3300/ >/dev/null 2>&1 || exit 1
CMD ["node", "server.mjs"]
