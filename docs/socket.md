# Socket Communication (app.js ↔ worker.js)

## Connection Architecture

- **Transport:** Node `net` TCP, newline-delimited JSON. No external dep (`ws`/`socket.io`).
- **Roles:**
  - `worker.js` → `SocketServer` (`src/core/socket/manager.js:SocketServer`) listens on `WORKER_SOCKET_HOST` (0.0.0.0) : `WORKER_SOCKET_PORT` (4500).
  - `app.js` → `SocketClient` (`SocketClient`) connects with exponential backoff.
- **Bidirectional:** Both can send at any time after handshake. Framing via `src/core/socket/channel.js:SocketChannel` (buffers `\n`, parses JSON).

```
app.js  (SocketClient)  ─TCP 127.0.0.1:4500─  SocketServer  (worker.js)
     │  handshake, ping/pong, health:update      │
     └───────────────────────────────────────────┘
```

## Message Protocol

Defined in `src/core/socket/protocol.js`:

```js
export const MESSAGE_TYPES = {
  HANDSHAKE: 'handshake',
  HANDSHAKE_ACK: 'handshake:ack',
  HEARTBEAT_PING: 'heartbeat:ping',
  HEARTBEAT_PONG: 'heartbeat:pong',
  WORKER_READY: 'worker:ready',
  WORKER_DOWN: 'worker:down',
  WORKER_ERROR: 'worker:error',
  WORKER_STATUS: 'worker:status',
  TASK_SUCCESS: 'task:success',
  TASK_FAILED: 'task:failed',
  TASK_DISPATCH: 'task:dispatch',
  HEALTH_UPDATE: 'health:update',
  HEALTH_REQUEST: 'health:request',
  ERROR: 'error',
};
```

Envelope:

```json
{ "id": "123-abc", "type": "worker:ready", "payload": { "worker": "avatar" }, "timestamp": 1717000000000 }
```

Serialized as `JSON.stringify(msg) + '\n'`.

### Direction

**app → worker:**

- `handshake` (on connect, payload `{role:'app'}`)
- `heartbeat:ping` (every 15s), expects `pong`
- `health:request` (request snapshot)
- `worker:status` (request workers snapshot)
- `task:dispatch` (future: `{worker, data}`)

**worker → app:**

- `handshake:ack` (on app connect, payload `{role:'worker', workers}`)
- `heartbeat:ping/pong`
- `worker:ready` `{worker, queue}`
- `worker:down` `{reason, workers}`
- `worker:error` `{worker, error, restartCount}`
- `task:success` `{worker, jobId, result}`
- `task:failed` `{worker, jobId, error}`
- `health:update` snapshot (broadcast on any health change)

Unknown types → log warn and reply `error`.

## Heartbeat / Health Monitoring

- **Interval:** `HEARTBEAT_INTERVAL_MS` default 15000ms (env). Worker `SocketServer` broadcasts `heartbeat:ping`; `SocketClient` also sends `ping` on its interval.
- **Timeout:** `HEARTBEAT_TIMEOUT_MS` 45000ms. `SocketClient` tracks `lastPong`; if `now - lastPong > timeout`, it closes channel and triggers disconnect + reconnect.
- **Not polling:** No per-second spam. Only interval pings and `health.on('change')` broadcasts (only on state transitions, not every request).
- **State:** `health.socket.workerConnected` (app) and `appConnected` (worker) + `lastHeartbeat` / `lastDisconnect`.

## Reconnection Behavior

### app (client) side

- States: `DISCONNECTED → CONNECTING → CONNECTED → RETRYING`.
- `scheduleReconnect(reason)` uses `computeBackoff(retryCount, SOCKET_RETRY_MIN_MS 1000, SOCKET_RETRY_MAX_MS 30000, factor 2)` with jitter ±10%.
- Guards:
  - `if (retryTimer) return` (deduplicates concurrent requests)
  - `if (status === CONNECTING) return`
  - `shuttingDown` check aborts
- On failure: `CONNECTING → DISCONNECTED → RETRYING → (delay) → CONNECTING`...
- Resets `retryCount = 0` on successful connect.
- `lastPong` reset on connect and on any message.

### worker (server) side

- Listens once; accepts multiple app connections (Set<SocketChannel>). `health.setSocketConnected('app', true/false)` based on `clients.size`.
- If server errors (`EADDRINUSE` etc.), logs and emits `error` (does not crash process).
- `broadcast(type,payload)` sends to all connected apps.

### Failure Behavior

- **Disconnect:** Both sides emit `disconnect`, mark peer as unavailable (`health.setSocketConnected`), clear heartbeat timers, schedule reconnect (client) or just update state (server).
- **No crash:** Socket errors are caught, logged, and recovered. `uncaughtException`/`unhandledRejection` handlers prevent process exit.
- **Message loss:** If socket not connected, `send()` returns false and logs warn; caller does not crash. Important task dispatches check `isConnected()` before send.

## Startup Order Resilience

- Worker can start before app: `SocketServer` listens; app will retry until worker appears.
- App can start before worker: `SocketClient` schedules reconnect with backoff until worker listens.
- Either can be restarted independently; other detects disconnect and reconnects automatically.
