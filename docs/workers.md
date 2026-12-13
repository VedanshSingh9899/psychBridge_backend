# Worker System

## Overview

`src/worker/worker.js` is the **central manager**. It initializes all workers, tracks status, isolates failures, and talks to `app.js` via socket. Individual workers never talk directly to `app.js`.

```
app.js  ↔  worker.js
              ├── avatar.worker.js (sharp, 4 sizes, concurrency 3)
              ├── pdf.worker.js    (stub, concurrency 2)
              └── future.worker.js (same pattern)
```

## Registration

Clean registry at `src/worker/registry.js`:

```js
// src/worker/worker.js
import registry from './registry.js';
import { avatarWorkerDef } from './workers/avatar.worker.js';
import { pdfWorkerDef } from './workers/pdf.worker.js';

registry.register(avatarWorkerDef);
registry.register(pdfWorkerDef);
// future: registry.register(otherWorkerDef);
```

Each definition:

```js
// src/worker/workers/avatar.worker.js
export const avatarWorkerDef = {
  name: 'avatar',
  queueName: 'avatar-processing',
  description: 'Resizes avatars to 4 WebP sizes',
  create: () => new AvatarWorker(),
};
```

`AvatarWorker` extends `BaseWorker` (`src/worker/base.js`):

```js
export class BaseWorker {
  constructor({ name, queueName, concurrency }) {}
  async processJob(job) {} // override
  async start(connection) {} // creates BullMQ Worker
  async stop() {}
}
```

## How to Create a New Worker

1. **Create file** `src/worker/workers/my.worker.js`:

```js
import { BaseWorker } from '../base.js';
import logger from '../../utils/logger.js';

export class MyWorker extends BaseWorker {
  constructor() {
    super({ name: 'my', queueName: 'my-processing', concurrency: 2 });
  }
  async processJob(job) {
    const { userId } = job.data;
    logger.info(`[my] job ${job.id} for ${userId}`);
    // ... work ...
    return { userId, ok: true };
  }
}

export const myWorkerDef = {
  name: 'my',
  queueName: 'my-processing',
  description: 'Does my thing',
  create: () => new MyWorker(),
};
export default myWorkerDef;
```

2. **Register** in `src/worker/worker.js`:

```js
import { myWorkerDef } from './workers/my.worker.js';
registry.register(myWorkerDef);
```

No changes to `app.js`, socket logic, or health logic needed.

## Worker Lifecycle

```
INITIALIZING → READY → (processing) → READY
                ↓ error
              ERROR → UNAVAILABLE → restart with backoff → READY
                ↓ STOPPED (graceful shutdown)
```

- `health.setWorkerStatus(name, status)` is single source.
- `worker.js` broadcasts `worker:ready`, `worker:error`, `worker:down` via socket.
- `app.js` mirrors status via `health` for `/health` and `/workers/status`.

## Status Tracking

`src/core/health.js`:

```js
health.getWorkerStatus('avatar') // {status, lastError, updatedAt, restartCount}
health.getAllWorkers()           // {avatar: {...}, pdf: {...}}
health.isWorkerConnected()       // socket workerConnected (app perspective)
```

Updated via:

- `BaseWorker.start()` → READY
- `worker:failed` / `worker:error` → ERROR (single job failure does NOT mark worker ERROR; only worker crash does)
- `scheduleWorkerRestart` → UNAVAILABLE during backoff
- Redis down → all workers UNAVAILABLE (deferred restart when Redis recovers)

## Failure Isolation

- Each worker has its own BullMQ `Worker` instance. Crash in `avatar` does not kill `pdf` or `worker.js` or `app.js`.
- `worker.js` catches `worker.on('error')`, `worker.on('failed')`, `process.on('uncaughtException')` per worker, logs, marks ERROR, broadcasts `worker:error`, and optionally restarts.
- Restart limits: `WORKER_MAX_RESTARTS` (default 5) within `WORKER_RESTART_WINDOW_MS` (60s). Exceeding stops restarts and marks ERROR, requires manual intervention. Prevents restart storms.
- Worker `processJob` throwing → BullMQ retries job (attempts 3, exponential 2s) as configured in `queue.add`, not infinite.

## Communication

- Workers report via `worker.js` → socket → `app.js`. App never queries workers directly.
- App can dispatch via `task:dispatch` (future) but currently queues via Redis; socket not data plane.

## Legacy

`src/worker/avatar.worker.js` is kept as deprecated shim that forwards to `worker.js` (so `node src/worker/avatar.worker.js` still works but logs deprecation). Preferred entry: `npm run worker` → `node src/worker/worker.js`.
