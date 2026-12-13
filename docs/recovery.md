# Dependency Recovery (Redis & PostgreSQL)

## Goals

- Never crash server because Redis or Postgres is temporarily down.
- One retry loop per dependency, not per request.
- Exponential backoff, not aggressive polling.
- Requests fail gracefully (503) without triggering new connections.

## State Management

`src/core/health.js` centralizes:

```js
health.redis    // {status: CONNECTED|DISCONNECTED|CONNECTING|RETRYING, lastError, retryCount, nextRetryAt, lastTransition}
health.postgres // same
health.socket   // {workerConnected, appConnected, lastHeartbeat, lastDisconnect}
health.workers  // Map name -> {status, lastError, updatedAt, restartCount}
```

Enums in `health.js`:

```js
export const STATUS = { CONNECTED, DISCONNECTED, CONNECTING, RETRYING };
export const WORKER_STATUS = { INITIALIZING, READY, STOPPED, ERROR, UNAVAILABLE };
```

Helpers: `isRedisAvailable()`, `isPostgresAvailable()`, `isWorkerConnected()`, `snapshot()` for `/health`.

No scattered booleans.

## Redis Recovery (`src/core/redisManager.js`)

- **Client:** `redis.createClient({ url: REDIS_URL, socket: { reconnectStrategy: false, connectTimeout: 5000 } })` — disables built-in reconnect; manager owns retry.
- **Single loop:** Module-level `retryTimer`, `currentState`, `retryCount`, `connectPromise`. `scheduleRetry(reason)` checks `if (retryTimer) return` and `if (currentState === CONNECTING) return` to deduplicate.
- **Flow on failure:**

```
CONNECTING → try connect + ping → catch → DISCONNECTED → RETRYING (schedule)
RETRYING (delay) → CONNECTING → retry → ...
success → CONNECTED (retryCount=0, clear timer)
```

- **Triggers:**
  - `initRedis()` at startup (non-blocking, catch → schedule)
  - `client.on('error')` (ignores if CONNECTING, dedup if RETRYING)
  - `client.on('end')`
  - `connectInternal` catch
- **Deduplication:** `connectInternal` early returns if already `CONNECTING` or `CONNECTED && isOpen`. `scheduleRetry` early returns if timer exists.
- **Requests:** `isRedisAvailable()` checks `health` + `client.isOpen`. `queueAvatarUpload` checks before `Queue.add`; if unavailable, deletes raw file and throws `503 SERVICE_UNAVAILABLE` without calling `connect`. `Db/redis.js` proxy returns dummy that throws if manager has no client, not a new connection.
- **Shutdown:** `shutdownRedis()` sets `shuttingDown=true`, clears timer, `quit()` or `disconnect()`, sets DISCONNECTED.

## Postgres Recovery (`src/core/pgManager.js`)

- **Pool:** Single `pg.Pool` created lazily via `createPool()`, with `pool.on('error')` → DISCONNECTED → scheduleRetry (dedup if RETRYING).
- **Health check:** `checkConnection()` does `pool.connect() → SELECT 1 → release` to verify. Called at `initPostgres()` startup and on retry.
- **Single loop:** `retryTimer`, `currentState`, `retryCount`, `checkPromise` (dedup concurrent checks). `scheduleRetry(reason)` same guards as Redis.
- **Flow:** `DISCONNECTED/CONNECTING → SELECT 1 success → CONNECTED` else `DISCONNECTED → RETRYING → delay → CONNECTING`...
- **Requests:** Services call `ensurePostgres()` or `isPostgresAvailable()` before `pool.query`/`pool.connect()`. If unavailable, throws 503 without new `pool.connect` storm. `auth`/`otp` map connection errors (`ECONNREFUSED`, `ETIMEDOUT`, etc.) to 503.
- **Shutdown:** `pool.end()`.

## Exponential Backoff (`src/core/retry.js`)

```js
export function computeBackoff(attempt, minMs, maxMs, factor=2) {
  const delay = Math.min(minMs * Math.pow(factor, attempt), maxMs);
  const jitter = delay * 0.1 * (Math.random()*2 - 1); // ±10%
  return Math.round(delay + jitter);
}
```

Defaults (env-configurable):

- Redis: `REDIS_RETRY_MIN_MS 1000`, `MAX 30000`, `FACTOR 2` → 1s, ~2s, ~4s, 8s, 16s, 30s cap.
- Postgres: same with `PG_*`.
- Socket: `SOCKET_RETRY_MIN_MS 1000`, `MAX 30000`.

Resets `retryCount=0` on success. Single `setTimeout` per dependency (with `unref` so it doesn't block exit). Logs each schedule: `[redis] scheduling reconnect #N in Nms`.

## Duplicate Retry Prevention

- **Per dependency:** One `retryTimer` variable, one `currentState`.
- **Before connect:** `if (CONNECTING) dedup`, `if (CONNECTED && isOpen) skip`.
- **Before schedule:** `if (retryTimer) skip`, `if (CONNECTING) skip`.
- **Request path:** Never calls `connect()` directly; only manager schedules. `ensureRedis()` only checks health, never connects.
- **Socket:** Same guards in `SocketClient.scheduleReconnect`.

## Queueing / Retry Behavior When Redis Down

- `queueAvatarUpload` **rejects cleanly** with 503 if Redis unavailable; deletes temp raw file; does not queue locally (avoids loss/duplication). BullMQ jobs have `attempts 3, backoff exponential 2s` for transient failures when Redis is up, not for when Redis is down at enqueue time.
- If Redis dies mid-processing, worker jobs will `failed` and be retried via BullMQ's retry, while `worker.js` marks workers UNAVAILABLE until Redis recovers.
- No unsafe fallback queue invented; task is rejected and client can retry later (returns `statusUrl` only on success).

## Postgres Down Behavior

- Auth/OTP/avatar DB operations throw 503, not 500, when connection errors detected. Middleware `authenticate` skips blacklist check if Postgres down (fail open, logs warn).
- `blacklistToken` / `isTokenBlacklisted` no-ops when Postgres unavailable (logs, returns false).
- No per-request `pool.connect()` storm; health gate blocks and manager retries in background.
