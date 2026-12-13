# Testing

## Stack

- **Runner:** Node.js built-in `node:test` (no Jest/Mocha needed) - `describe`, `it`, `beforeEach`, `afterEach`, `mock`
- **HTTP:** `supertest` for Express route testing (no live server, no fetch)
- **Mocking:** Stub `pool.query`, `redisClient`, `bullmq.Job.fromId`, `fs` via `mock.method` or manual assignment. No real Postgres/Redis required for unit/API tests.
- **Env:** `NODE_ENV=test` makes app not auto-listen and uses dummy BullMQ queues + lazy Redis connect.

## Commands

```bash
# run all tests (recommended)
npm test
# -> NODE_ENV=test node --test test/*.test.js test/**/*.test.js
# On Windows: npm test already sets nothing; test files set process.env.NODE_ENV='test' themselves.

# watch mode
npm run test:watch

# run single file
node --test test/utils.test.js
node --test test/app.test.js
node --test test/auth.test.js
node --test test/avatar.test.js

# with coverage (Node 22)
node --test --experimental-test-coverage test/*.test.js
```

Config: `package.json:scripts.test = "node --test test/**/*.test.js"` (covers `test/*.test.js` and subfolders).

## Structure

```
test/
├── utils.test.js   # pure utils: validator, response, otp, jwt (no mocks)
├── app.test.js     # core: GET / , GET /health , POST / , 404
├── auth.test.js    # all /auth routes (mocked pool/redis/jwt)
└── avatar.test.js  # all /avatars routes (mocked pool/fs/Job)
```

Old `test/api.test.js` (integration via real Postgres/Redis + fetch + spawn) was removed - it required live services and a listening server. New suite is fully mocked and runs offline in ~1-2s.

## What is tested

### utils.test.js (16 tests)
- `validator`: emailValidator, normalizeRole, requireField, sanitizeUser, authError
- `response`: sendSuccess / sendError
- `otp`: generateOTP format
- `jwt`: sign/verify access & refresh, rejects wrong type/tampered

### app.test.js (5 tests)
- `GET /` -> 200 Hello World text
- `GET /health` -> { success:true, status:"ok", uptime }
- `POST /` -> echoes `recivedData` (typo kept)
- `GET /nope` -> 404 NOT_FOUND
- `POST /nope` -> 404

### auth.test.js (15 tests)
| Route | Cases |
|-------|-------|
| `POST /auth/signup/send-otp` | missing email ->400, invalid role ->400 |
| `POST /auth/login` | user not found 401, missing fields 400, valid credentials 200+tokens |
| `POST /auth/refresh` | missing token 400, invalid token 401, valid token 200 |
| `GET /auth/me` | no token 401, invalid token 401, valid token+mocked DB 200 |
| `POST /auth/logout` | no token 401, valid token 200 + blacklist |
| `POST /auth/forgot-password` | stub 200 |
| `POST /auth/reset-password` | stub 200 |

Mocks: `pool.query` for users/roles/refresh_token, `jwt.sign` for tokens, `pool.connect` + `redisClient` for OTP path. `auth.services.refresh` now wraps `verifyRefreshToken` to return 401 instead of 500 for invalid JWT.

### avatar.test.js (10 tests)
| Route | Cases |
|-------|-------|
| `POST /avatars/:userId` | no file 400, invalid mime 400, valid png 202, >5MB 400 |
| `GET /avatars/:userId` | no DB row 404, file exists 200 stream + headers, file missing 404 |
| `DELETE /avatars/:userId` | always 200 |
| `GET /avatars/jobs/:jobId/status` | not found 404, found 200 |

Mocks: `pool.query` for `user_avatar`, `fs.mkdirSync/writeFileSync/rmSync` for real temp files under `src/storage/processed/`, `bullmq.Job.fromId` mock, dummy queue avoids Redis.

Note: Avatar routes **currently have no `authenticate` middleware** - tests document this as 400 not 401. If you add `authenticate`, update tests to expect 401 for unauthenticated.

## Mocking strategy (how to add new tests)

```js
import { mock } from 'node:test';
import request from 'supertest';
import { pool } from '../src/db/postgress.js';
let app = (await import('../src/app.js')).default;

// Stub DB
let orig = pool.query.bind(pool);
pool.query = async (text, params) => {
  if (text.includes('FROM users')) return { rowCount:1, rows:[...] };
  return { rowCount:0, rows:[] };
};
// ... test ...
pool.query = orig;

// Stub BullMQ job
import { Job } from 'bullmq';
mock.method(Job, 'fromId', async () => ({ id:'1', getState:async()=>'completed', returnvalue:{}, failedReason:null }));
// auto-restored by mock.restoreAll() in afterEach
```

For `avatarService` (ESM namespace is frozen), stub lower layers (`pool.query`, `fs`) instead of `avatarService.getAvatarUrls =`.

## Integration tests (optional, needs real services)

If Postgres + Redis are running, you can run a real integration manually:

```bash
# terminal 1
npm run dev    # or node src/app.js
# terminal 2
node src/worker/avatar.worker.js
# terminal 3
curl -X POST http://localhost:3000/auth/signup/send-otp -H "Content-Type: application/json" -d '{"email":"you@test.com","institute_id":"uuid","role":"student"}'
# then verify otp, login, etc. via curl
```

The old `test/api.test.js` pattern (spawn + fetch) is not included by default because it requires live infra and is flaky on CI without Docker.

## CI

- No DB/Redis needed - `npm test` passes offline.
- If you run in Docker, ensure `NODE_ENV=test` so queues are dummy and Redis not required.
- Add to GitHub Actions:

```yaml
- run: npm ci
- run: npm test
```

## Troubleshooting

- `Cannot redefine property` when mocking ESM namespace: stub `pool.query` or `Job.fromId` instead of `avatarService.*`.
- `ECONNREFUSED 6379` spam: means a real `new Queue` was created in test. Ensure `NODE_ENV=test` was set before import (tests set it, or run `NODE_ENV=test node --test ...`). Services now lazy-check `process.env.NODE_ENV` at call time to avoid this.
- First auth test takes ~400ms: normal due to bcrypt hash in login test (cost 4). Signup send-otp first test may take longer due to pool mock timing but still <1s after fixes.
