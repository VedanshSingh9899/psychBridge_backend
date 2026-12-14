# Configuration

## Primary Config

`src/config/env.js` loads `src/config/.env` (via `path.join(import.meta.dirname, '.env')`). Not root `.env`. Mirror at `.env.example` for Docker.

Copy: `cp src/config/.env.example src/config/.env` then edit.

## Environment Variables

| Var | Default | Notes |
|-----|---------|-------|
| `NODE_ENV` | `development` | `test` → dummy queues, no socket, health CONNECTED |
| `HOST` | `localhost` | App host |
| `PORT` / `SERVER_PORT` | `3000` | App port |
| `API_PREFIX` | `` | e.g. `/api` prefixes all routes |
| `REDIS_URL` | `redis://localhost:6379` | Used by node-redis (OTP) and BullMQ (queues, ioredis) |
| `PG_HOST` | `localhost` | |
| `PG_PORT` | `5432` | |
| `PG_USER` | `postgres` | |
| `PG_PASSWORD` | `vedansh` | **Change** |
| `PG_DATABASE` | `sanshrita` | or `edtech` |
| `PG_SSL` | `false` | `true` enables SSL |
| `PG_POOL_MAX` | `10` | Pool max connections |
| `PG_IDLE_TIMEOUT_MS` | `30000` | |
| `PG_CONN_TIMEOUT_MS` | `2000` | |
| `JWT_SECRET` | `your_jwt_secret_key` | **Change in prod** |
| `JWT_EXPIRES_IN` | `1h` | Access token |
| `JWT_REFRESH_EXPIRES_IN` | `7d` | Refresh token |
| `EMAIL_PROVIDER` | `gmail_api` | `gmail_api` (HTTPS port 443) or `smtp` |
| `GMAIL_CLIENT_ID` | `` | Google OAuth2 Client ID |
| `GMAIL_CLIENT_SECRET` | `` | Google OAuth2 Client Secret |
| `GMAIL_REFRESH_TOKEN` | `` | OAuth2 Refresh Token (`gmail.send` scope) |
| `GMAIL_USER` | `psycbridge@gmail.com` | Sender Gmail account |
| `EMAIL_FROM` | `"psycBridge" <psycbridge@gmail.com>` | `From` header |
| `OTP_EXPIRATION` | `300` | seconds |
| **Worker Socket** | | |
| `WORKER_SOCKET_HOST` | `127.0.0.1` | App client target |
| `WORKER_SOCKET_PORT` | `4500` | Server listen port |
| **Heartbeat** | | |
| `HEARTBEAT_INTERVAL_MS` | `15000` | Ping interval (both sides) |
| `HEARTBEAT_TIMEOUT_MS` | `45000` | Pong timeout → disconnect |
| **Retry Backoff** | | |
| `REDIS_RETRY_MIN_MS` | `1000` | First retry |
| `REDIS_RETRY_MAX_MS` | `30000` | Cap |
| `REDIS_RETRY_FACTOR` | `2` | Exponential factor |
| `PG_RETRY_MIN_MS` | `1000` | |
| `PG_RETRY_MAX_MS` | `30000` | |
| `PG_RETRY_FACTOR` | `2` | |
| `SOCKET_RETRY_MIN_MS` | `1000` | |
| `SOCKET_RETRY_MAX_MS` | `30000` | |
| **Worker Restart** | | |
| `WORKER_MAX_RESTARTS` | `5` | Max restarts in window |
| `WORKER_RESTART_WINDOW_MS` | `60000` | Window for restart budget |

All `*RETRY*` use `computeBackoff(attempt, min, max, factor)` with ±10% jitter: `min * factor^attempt` capped at `max`.

## Config Files

- `src/config/env.js` – central, with defaults if `.env` missing.
- `src/config/.env` – primary (gitignored).
- `.env.example` – root mirror for Docker.
- `docker.yaml` – compose env hardcoded (update `JWT_SECRET`, `PG_PASSWORD` for prod).
- `dockerfile` – `CMD ["node","src/app.js"]`, `NODE_ENV=production`.

## Timeouts and Worker Settings

- **Avatar:** concurrency 3, queue `avatar-processing`, jobs `attempts 3, backoff exponential 2s`, sizes 40/150/400/800 WebP q85, `withMetadata(false)`.
- **PDF:** concurrency 2, queue `pdf-processing`, stub.
- **BullMQ:** uses `REDIS_URL`, not custom timeout.
- **HTTP:** No request timeout (use LB).

## Example `.env`

```ini
NODE_ENV=development
HOST=0.0.0.0
PORT=3000
API_PREFIX=
REDIS_URL=redis://localhost:6379
PG_HOST=localhost
PG_PORT=5432
PG_USER=postgres
PG_PASSWORD=change_me
PG_DATABASE=sanshrita
PG_SSL=false
JWT_SECRET=strong_random_string
JWT_EXPIRES_IN=1h
JWT_REFRESH_EXPIRES_IN=7d
OTP_EXPIRATION=300
WORKER_SOCKET_HOST=127.0.0.1
WORKER_SOCKET_PORT=4500
HEARTBEAT_INTERVAL_MS=15000
HEARTBEAT_TIMEOUT_MS=45000
REDIS_RETRY_MIN_MS=1000
REDIS_RETRY_MAX_MS=30000
PG_RETRY_MIN_MS=1000
PG_RETRY_MAX_MS=30000
SOCKET_RETRY_MIN_MS=1000
SOCKET_RETRY_MAX_MS=30000
WORKER_MAX_RESTARTS=5
WORKER_RESTART_WINDOW_MS=60000
```

## Docker Env

In `docker.yaml`, `app` service env mirrors above but with `PG_HOST=postgres`, `REDIS_URL=redis://redis:6379`. Update secrets before prod.

## Updating

1. Edit `src/config/.env`
2. Restart both `app.js` and `worker.js` (they read env at import).
3. No rebuild needed (except Docker: `docker compose -f docker.yaml up --build`).
