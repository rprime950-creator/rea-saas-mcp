# Stage 1: build TypeScript gateway
FROM node:22-slim AS builder
WORKDIR /app

COPY package.json tsconfig.json tsconfig.build.json ./
RUN npm install --no-audit --no-fund --ignore-scripts

COPY src ./src
RUN npm run build

# Stage 2: lean non-root production runtime
FROM node:22-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3100 \
    DATA_DIR=/data

RUN groupadd -r rea && useradd -r -g rea -m -d /home/rea rea \
    && mkdir -p /data && chown -R rea:rea /data /app

COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist

USER rea
VOLUME ["/data"]
EXPOSE 3100

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3100) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/index.js"]
