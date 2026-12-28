# syntax=docker/dockerfile:1
# ── Stage 1: builder ─────────────────────────────────────────────────────────
FROM node:22-alpine AS builder

WORKDIR /build

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY tsconfig.json ./
COPY src/ ./src/
COPY widgets/ ./widgets/
COPY admin/ ./admin/
COPY scripts/ ./scripts/

RUN npm run build


# ── Stage 2: runtime ─────────────────────────────────────────────────────────
FROM node:22-alpine AS runtime

RUN addgroup -S mcpgroup && adduser -S mcpuser -G mcpgroup

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts

COPY --from=builder /build/dist ./dist/

RUN mkdir -p /app/execution-state /app/admin-config && chown -R mcpuser:mcpgroup /app
USER mcpuser

EXPOSE 3000

# Health endpoint exposes only liveness; MCP and approvals require authentication.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/health > /dev/null || exit 1

CMD ["node", "dist/http.js"]
