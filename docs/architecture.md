# Architecture Overview

## High-Level Structure

```
                ┌─────────────────────────────────┐
                │            Client               │
                │        (Web / App)              │
                └──────────────┬──────────────────┘
                               │ HTTP (Express 5, ESM)
                               ▼
                ┌─────────────────────────────────┐       ┌──────────────┐
                │            app.js               │─────▶│  PostgreSQL  |
                │   Express · pg · Redis · JWT    │       │   (pg pool)  │
                │   Health · Socket Client        │◀────▶│              │
                └──────────────┬──────────────────┘       └──────────────┘
                               │
                               │  TCP Socket (net, JSON lines)
                               │  Heartbeat · Events · Health sync
                               ▼
                ┌─────────────────────────────────┐      ┌──────────────┐
                │          worker.js              │─────▶│   Redis      │
                │   Central Worker Manager        │      │ (node-redis +│
                │   Registry · Socket Server      │◀────▶│  BullMQ /    │
                │   Health · Graceful Shutdown    │      │  ioredis)    │
                └──────┬──────────┬───────────────┘      └──────────────┘
                       │          │
           ┌───────────▼──┐  ┌────▼──────────┐  ┌────────────────┐
           │ avatar.worker│  │  pdf.worker   │  │ future.worker  │
           │  sharp 40/   │  │  stub 2-conc  │  │  (registry)    │
           │ 150/400/800  │  │               │  │                │
           └──────────────┘  └───────────────┘  └────────────────┘
                 BullMQ queues: avatar-processing, pdf-processing
```

**New hierarchy:**

```
app.js  ↔  (persistent TCP socket)  ↔  worker.js  →  individual workers
```

- `app.js` never talks directly to individual workers.
- `worker.js` owns all workers via `src/worker/registry.js`.
- Adding a worker = create file + one `register` line.

## Layer Separation

```
src/
├── app.js                    # HTTP + health + SocketClient + graceful shutdown
├── config/env.js            # Central env (PORT, PG_*, REDIS_URL, WORKER_SOCKET_*, HEARTBEAT_*, RETRY_*)
├── core/
│   ├── health.js             # Centralized state: redis/postgres/socket/workers (EventEmitter)
│   ├── redisManager.js       # Single retry loop, exponential backoff for Redis
│   ├── pgManager.js          # Single retry loop for Postgres
│   ├── retry.js              # Backoff helper with jitter
│   └── socket/
│       ├── protocol.js       # MESSAGE_TYPES + framing
│       ├── channel.js        # Newline JSON channel over net.Socket
│       └── manager.js        # SocketServer (worker) + SocketClient (app)
├── db/
│   ├── postgress.js          # Re-exports pool from pgManager (backward compat)
│   └── redis.js              # Proxy to redisManager client
├── worker/
│   ├── worker.js             # Central manager (npm run worker)
│   ├── registry.js           # registerWorker({name, create})
│   ├── base.js               # BaseWorker abstraction
│   ├── workers/
│   │   ├── avatar.worker.js  # AvatarWorker (sharp)
│   │   └── pdf.worker.js     # PdfWorker stub
│   └── avatar.worker.js      # Deprecated shim -> worker.js
├── routes/, controllers/, services/, models/, middlewares/, utils/  # same as before
```

## Data Flows

### Auth Flow (with resilience)
1. `POST /auth/signup/send-otp` → `otp.services.sendOTP` checks `isPostgresAvailable()` + `isRedisAvailable()` (503 if down, no reconnect storm) → validate role/institute → `BEGIN` → `COMMIT` → `generateOTP` → `hSet email:{email}` + `expire` + `set phone` in Redis → (mailer). Errors mapped: connection → 503, validation → 400.
2. `POST /auth/signup/verify-otp` → `hGetAll` → expiry/type check → `signup()` transactional (users, user_roles, student/teacher) → tokens.

### Avatar Flow (decoupled)
1. `POST /avatars/:userId` (multer memory 5MB, JPEG/PNG/WebP) → `avatar.services.queueAvatarUpload` checks `isRedisAvailable()` (503 if down, cleans raw file, no queue creation) → `Queue.add('process-avatar', {userId, rawPath})` with `attempts 3, backoff exponential 2s`.
2. Central `worker.js` hosts `AvatarWorker` (BullMQ Worker `avatar-processing`, concurrency 3). Picks job → sharp 4 sizes (thumbnail 40, small 150, medium 400, large 800) WebP q85, strip metadata → `saveProcessedAvatar` → `upsertAvatar` → delete raw.
3. `GET /avatars/:userId` streams `small.webp` from `src/storage/processed/:userId/`.

### Socket Control Plane
- Not data plane (queues still via Redis). Socket carries: handshake, heartbeat, worker lifecycle (`worker:ready`, `worker:down`, `worker:error`), task notifications (`task:success`, `task:failed`), health sync (`health:update`).

## Key Design Decisions (added)

| Decision | Rationale |
|----------|-----------|
| No ORM | Direct SQL control |
| BullMQ + Redis (ioredis) + node-redis (OTP) | Separate clients, same host, unified health |
| Central `health.js` (EventEmitter) | Single source for redis/postgres/socket/workers, prevents scattered booleans |
| `redisManager`/`pgManager` single retry loop + exponential backoff | Prevents connection storms, duplicate timers, log spam |
| TCP `net` socket with newline JSON (no ws dependency) | Persistent, lightweight, startup-order independent |
| `SocketServer` (worker) + `SocketClient` (app) with heartbeat 15s / timeout 45s | Detects dead peer, backoff reconnect, no aggressive polling |
| `BaseWorker` + `registry.js` | One-line registration, isolated failures, restart budget |
| Multer memory | Worker owns storage location |
| Layer separation | Testability, maintainability |

## Security & Scaling (unchanged + updates)
- Passwords bcrypt 12, JWT HS256 1h/7d, OTP 6-digit 5m, file 5MB, metadata stripped, blacklist on logout.
- Stateless API behind LB, workers scale horizontally (`concurrency` per worker), Redis Cluster / PG pooling (max 10), file storage pluggable (S3).

## Failure Degradation Principle

```
Dependency fails → Detect → Update health → Inform peer via socket → Continue degraded
→ Centralized recovery retries with backoff → Recover → Update health → Resume
```

Not: `Redis down → server crash` or `PG down → every request reconnects`.
