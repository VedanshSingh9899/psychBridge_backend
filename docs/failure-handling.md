# Failure Handling

## Redis Goes Down

1. `redisManager` detects: `client error` / `end` / `connect failed` → `health.redis = DISCONNECTED` → `scheduleRetry` with backoff (1s,2s,4s... up to 30s, jitter). Single timer, no duplicate.
2. `health` emits `change` → `worker.js` marks all `workerInstances` as `UNAVAILABLE`, broadcasts `health:update` via socket.
3. `app.js`:
   - `queueAvatarUpload` → checks `isRedisAvailable()` → 503 `SERVICE_UNAVAILABLE` (no queue, raw file cleaned), no new connection attempt.
   - `otp.services` → `ensureRedis()` → 503 (no Redis `hSet`/`EXISTS` storm).
   - `/health` → `status: degraded`, `dependencies.redis: RETRYING`, `workers: UNAVAILABLE`.
4. Background `retryTimer` fires → `connectInternal` → `CONNECTING` → try `connect + ping`. On success → `CONNECTED`, `retryCount=0`, `health` broadcasts recovered, `worker.js` starts workers again.

**Not:** every request `await redisClient.connect()`.

## PostgreSQL Goes Down

1. `pgManager` detects: `pool error` / `checkConnection` `SELECT 1` fails → `health.postgres = DISCONNECTED` → schedule retry (same backoff, single timer).
2. Services (`auth`, `otp`, `avatar.model`, `jwt.blacklist`) call `ensurePostgres()` / `isPostgresAvailable()` → throw 503 with `SERVICE_UNAVAILABLE` (not 500), no per-request `pool.connect()` storm.
3. `/health` shows `postgres: DISCONNECTED/RETRYING`.
4. Recovery: `retryTimer` → `checkConnection` → `SELECT 1` ok → `CONNECTED` → health update → app resumes normal.

## worker.js Crashes / Unreachable

- `app.js` `SocketClient` detects `close`/`error` or heartbeat timeout (45s) → `health.socket.workerConnected = false` → `scheduleReconnect` with backoff (1s,2s...30s, single timer).
- App continues serving non-worker routes (auth, health). Worker-dependent routes (`POST /avatars`) return 503 if Redis/worker unavailable, but app does not crash.
- When `worker.js` restarts, its `SocketServer` re-listens, `app` reconnects, handshake exchanges workers snapshot, `app` marks `workerConnected=true`.

## Individual Worker Crashes (e.g., avatar)

- `AvatarWorker` BullMQ `Worker` per queue, isolated. `worker.on('error')` or `processJob` throw → `worker.js` catches:
  - Logs `worker:error`
  - `health.setWorkerStatus('avatar', ERROR/UNAVAILABLE)`
  - Broadcasts `worker:error` or `task:failed` via socket to app
  - `scheduleWorkerRestart` with backoff (1s,2s,5s...30s) and limit `WORKER_MAX_RESTARTS=5` in `WORKER_RESTART_WINDOW_MS=60s`. Prevents restart storm.
- Other workers (`pdf`) unaffected. `worker.js` and `app.js` stay up.
- Repeated failures beyond limit → marks `ERROR` and stops restarting (requires manual restart, logs).

## Socket Connection Disconnects

- **Detection:** `net` `close`/`end`/`error` events + heartbeat timeout (no `pong` in 45s).
- **Handling:** Both sides `clearHeartbeat`, mark peer `DISCONNECTED`, log. `SocketClient` schedules reconnect with backoff (single timer, `CONNECTING` guard). `SocketServer` just updates `appConnected` count; no reconnect needed (it listens).
- **No crash:** Errors caught, `send()` checks `writable`, returns false and warns instead of throwing.
- **Recovery:** Client retries, server accepts new connection, exchanges `handshake` + `handshake:ack`, restores `CONNECTED`, resumes `health:update` broadcasts.

## Request Behavior When Dependencies Down (summary)

- Each service entry checks `isRedisAvailable()` / `isPostgresAvailable()` **once**; if down, immediately throws 503 (or skips optional check) without calling `connect()`.
- Controller maps 503 via `sendError` or `res.status(503)`.
- Rate limiter `rateLimiter` already fails open (`next()` if Redis error).
- No request creates new `redis.createClient` or `new Pool` or new `Queue` (queue creation guarded by health).

## Error Boundaries

- `process.on('uncaughtException')` / `unhandledRejection` in both `app.js` and `worker.js` → log, mark health, **do not exit** (except shutdown signal).
- Socket `parseError`, `message` validation → warn, not crash.
- DB `pool.query` wrapped to map `ECONNREFUSED` etc. to 503, not 500.
- `try/catch` around `client.query('ROLLBACK')` / `release()` to avoid secondary throw.
- No giant `try { everything } catch {}`; errors classified (VALIDATION_ERROR 400, SERVICE_UNAVAILABLE 503, etc.) and reported via socket when relevant.
