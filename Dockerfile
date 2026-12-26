FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

# Zero dependencies: nothing to install, copy only runtime files.
COPY package.json ./
COPY src ./src

USER node
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT:-8080}/health" || exit 1

CMD ["node", "src/server.js"]
