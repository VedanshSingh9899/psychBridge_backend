FROM node:20-alpine

# tini ensures clean PID 1 signal forwarding (SIGTERM) and zombie reaping
# when START_MODE=all supervises both API and Worker processes
RUN apk add --no-cache tini

WORKDIR /app

# Install production dependencies with deterministic lockfile
COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Copy application source and idempotent PostgreSQL schema
COPY src ./src
COPY psycbridge-schema.sql ./psycbridge-schema.sql

# Pre-create writable storage directories for non-root container execution
RUN mkdir -p /app/storage/kyc/incoming \
             /app/storage/kyc/vault \
             /app/src/storage/raw \
             /app/src/storage/processed \
    && chown -R node:node /app

USER node

# Production defaults (Render automatically overrides PORT at runtime)
# START_MODE:
#   - "all"    : Runs Express API + Central Worker Manager (avatar, pdf, kyc-document-worker) together
#   - "api"    : Runs Express API only
#   - "worker" : Runs Central Worker Manager only
ENV NODE_ENV=production \
    DOCKER=true \
    HOST=0.0.0.0 \
    PORT=3000 \
    START_MODE=all \
    KYC_WORKER_MODE=queue \
    WORKER_SOCKET_HOST=127.0.0.1 \
    WORKER_SOCKET_PORT=4500

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD node -e "const p=process.env.PORT||3000;fetch('http://127.0.0.1:'+p+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "src/start.js"]
