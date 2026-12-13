# Startup and Shutdown

## Startup Behavior

Both processes initialize dependencies **in parallel** and **non-blockingly**. Startup never crashes because a dependency is temporarily down; it marks unavailable and recovers via retry manager.

### app.js (`src/app.js:startServer`)

```
initDependencies()  // parallel: initPostgres(), initRedis() (each sets health CONNECTED or schedules retry)
        ↓
initSocketClient() // creates SocketClient, connect() → retry loop if worker not yet listening
        ↓
app.listen(PORT)   // still listens even if redis/pg are RETRYING
```

- `health` starts DISCONNECTED for both, transitions to CONNECTING → CONNECTED or RETRYING.
- `initPostgres` does `SELECT 1` check; `initRedis` does `connect + ping`.
- If either fails, logs warn and schedules retry, but `app.listen` proceeds. `/health` shows `degraded`.
- Socket client: if `worker.js` not yet up, `connect ECONNREFUSED` → `RETRYING` → backoff retry until worker appears.

### worker.js (`src/worker/worker.js:start`)

```
registerAllWorkers()  // avatar, pdf
        ↓
initPostgres() + initRedis() (parallel, non-blocking)
        ↓
SocketServer.listen(0.0.0.0:4500) // always, even if redis down
        ↓
health.on('change') listener + initial worker start if redis CONNECTED else defer
        ↓
broadcast worker:ready
```

- If Redis down at startup: logs `redis not available at startup - workers deferred`, marks each worker `UNAVAILABLE`, still starts socket server so app can connect and get health.
- `health.on('change')` watches for `redis CONNECTED` → starts all deferred workers with backoff.
- If Redis recovers later, workers start automatically.

### Tests

`NODE_ENV=test` bypasses real connections: both managers immediately set `CONNECTED`, socket not started, pool/redis are mocks.

## Startup Order Resilience

| Order | Behavior |
|-------|----------|
| `app.js` before `worker.js` | App socket `CONNECTING` → `RETRYING` with backoff until worker listens → handshake → `CONNECTED`. No crash. |
| `worker.js` before `app.js` | Worker socket listening, marks `appConnected=false` until app connects. App later connects → `CONNECTED`. |
| Redis down before both start | Both mark `RETRYING`, still start HTTP/socket servers. Recover when Redis up. |
| Postgres down before both | Same, but app/worker still run; DB routes return 503. |
| Both deps down | Both servers still start, both RETRYING, health `degraded`, no crash. |

No `depends_on` crash; Docker `healthcheck` only for compose ordering, not required for code.

## Graceful Shutdown Flow

### app.js

Triggered by `SIGTERM` / `SIGINT`:

```
SIGTERM → gracefulShutdown()
  1. server.close() // stop accepting new HTTP, wait up to 5s for existing
  2. socketClient.shutdown() // clear retryTimer, clear heartbeat, close channel, set DISCONNECTED
  3. shutdownRedis() // clear retryTimer, quit/disconnect, set DISCONNECTED
  4. shutdownPostgres() // clear retryTimer, pool.end()
  5. log "shutdown complete" → process.exit(0) after 200ms (flush)
```

`isShuttingDown` guard prevents double invocation. `server.close` timeout 5s prevents hang.

### worker.js

```
SIGTERM/SIGINT → shutdown()
  1. broadcast worker:down {reason, workers}
  2. stopAllWorkers() // each BaseWorker.close() → BullMQ Worker.close()
  3. socketServer.stop() // clear heartbeat, close all client channels, server.close()
  4. shutdownRedis() + shutdownPostgres()
  5. exit 0 after 200ms
```

Also handlers:

- `process.on('uncaughtException')` → log, mark `manager ERROR`, **not exit** (unless shutdown).
- `unhandledRejection` → log.
- `retryTimer.unref()` → timers don't block exit.
- `shuttingDown` flag stops new retries/restarts in all managers.

### Docker / Manual

- `docker compose -f docker.yaml up` → app depends on postgres/redis `healthy`, but even if they become unhealthy later, app/worker handle via retry.
- Manual: `npm run dev` (app) + `npm run worker` (central) in separate terminals, either order.
- Kill with `Ctrl+C` (SIGINT) → graceful logs, no zombie.
