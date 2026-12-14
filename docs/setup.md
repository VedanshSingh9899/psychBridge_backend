# Setup & Running

> The runnable Phase 1.5 Talk Now schema is [`../schema.sql`](../schema.sql).
> The older academic/EdTech schema at `src/models/databse.sql` is retained for
> legacy auth/profile work and is not interchangeable with the Talk Now schema.

This merges the former `how_to_run.md` and `postgre.md` (which were moved here). Original files remain at root for backward compat but canonical docs are here.

## Requirements

- **Node.js** 18+ (tested 22), npm
- **PostgreSQL** 14+ (`localhost:5432`)
- **Redis** 7+ (`localhost:6379`)
- Git

Optional: Docker + Docker Compose if you prefer containers.

## Quick start (local)

```bash
git clone <repo>
cd psycBridge\backend
npm i

# 1. env
cp src/config/.env.example src/config/.env
# edit src/config/.env - fill PG_*, REDIS_URL, JWT_SECRET etc.
# also cp .env.example .env if you use root env (not required, src/config/.env is primary)

# 2. initialize the Phase 1.5 Talk Now database
psql -U postgres -c "CREATE DATABASE psycbridge;"
psql -U postgres -d psycbridge -f schema.sql

# 3. verify services
redis-cli ping        # -> PONG
psql -U postgres -d psycbridge -c "\dt"

# 4. run app
npm run dev          # node src/index.js -> http://localhost:3000
# or
npm start

# 5. run central worker manager (second terminal)
npm run worker     # node src/worker/worker.js (starts avatar + pdf workers, socket server)
# or: node src/worker/worker.js
# legacy avatar standalone: npm run worker:avatar (deprecated)

# 6. tests (no DB/Redis needed)
npm test
```

**Important:** Run both `src/app.js` and `worker` from **repo root**. Storage paths are `src/storage/raw/` and `src/storage/processed/` relative to `process.cwd()`. Running from `src/` breaks paths.

## Environment variables

Primary file: `src/config/.env` (loaded by `src/config/env.js` via `path.join(import.meta.dirname, '.env')`). Root `.env.example` is mirrored for Docker. Full list in [Configuration](configuration.md).

| Var | Example | Notes |
|-----|---------|-------|
| `NODE_ENV` | `development` | `test` disables auto-listen & dummy queues, health CONNECTED |
| `HOST` | `localhost` | App host |
| `PORT` | `3000` | App port (`env.PORT` / `env.SERVER_PORT` both supported) |
| `API_PREFIX` | `` (empty) | Prefix for all routes, e.g. `/api` |
| `REDIS_URL` | `redis://localhost:6379` | BullMQ + OTP store. Also read by `src/db/redis.js` |
| `PG_HOST` | `localhost` | |
| `PG_PORT` | `5432` | |
| `PG_USER` | `postgres` | |
| `PG_PASSWORD` | `vedansh` | Change me |
| `PG_DATABASE` | `sanshrita` | or `edtech` |
| `PG_SSL` | `false` | |
| `PG_POOL_MAX` | `10` | |
| `PG_IDLE_TIMEOUT_MS` | `30000` | |
| `PG_CONN_TIMEOUT_MS` | `2000` | |
| `JWT_SECRET` | `replace_with_strong_secret` | HS256 |
| `JWT_EXPIRES_IN` | `1h` | |
| `JWT_REFRESH_EXPIRES_IN` | `7d` | |
| `EMAIL_PROVIDER` | `gmail_api` | HTTPS Gmail REST API (works on Render free tier) |
| `GMAIL_CLIENT_ID` | `<google-client-id>` | Google Cloud OAuth 2.0 Web Client ID |
| `GMAIL_CLIENT_SECRET` | `<google-client-secret>` | Google Cloud OAuth 2.0 Client Secret |
| `GMAIL_REFRESH_TOKEN` | `<refresh-token>` | Run `npm run gmail:token` to generate |
| `GMAIL_USER` | `psycbridge@gmail.com` | Sender Gmail address |
| `EMAIL_FROM` | `"psycBridge" <psycbridge@gmail.com>` | Sender display name + address |
| `OTP_EXPIRATION` | `300` | seconds |
| `WORKER_SOCKET_HOST` | `127.0.0.1` | App → worker socket host |
| `WORKER_SOCKET_PORT` | `4500` | Worker server listen port |
| `HEARTBEAT_INTERVAL_MS` | `15000` | Socket ping interval |
| `HEARTBEAT_TIMEOUT_MS` | `45000` | Pong timeout |
| `REDIS_RETRY_MIN_MS` | `1000` | Redis backoff min |
| `REDIS_RETRY_MAX_MS` | `30000` | Redis backoff cap |
| `SOCKET_RETRY_MIN_MS` | `1000` | Socket reconnect min |
| `SOCKET_RETRY_MAX_MS` | `30000` | Socket reconnect cap |
| `WORKER_MAX_RESTARTS` | `5` | Max restarts per window |
| `WORKER_RESTART_WINDOW_MS` | `60000` | Window |

`src/config/.env.example` has commented defaults. Copy it.

`src/config/env.js` defaults if vars missing: PG sanshrita, redis localhost, JWT `your_jwt_secret_key`.

## Database setup

For the current Talk Now flow, use `schema.sql`. It creates:

- `devices`, `cases`, `sessions`, `messages`, and `listener_presence`
- UUID identifiers for cases, sessions, and messages
- ownership and lifecycle foreign keys, including the case/session link
- constraints for supported languages, risk/status values, and session channels

The legacy academic schema is `src/models/databse.sql` (note spelling
`databse`, kept for compatibility). It includes:

- `institutes`, `users`, `roles` (seed admin/teacher/student), `user_roles`, `students`, `teachers`, `programs`, `subjects`, `program_subjects`, `academic_sessions`, `lectures`, `attendance`, `announcements`, `goal_status`+`personal_goals`, `user_avatar`, `blacklisted_tokens`, indexes.

**Create schema (choose one):**

```bash
# fresh DB
psql -U postgres -c "CREATE DATABASE sanshrita;"
psql -U postgres -d sanshrita -f src/models/databse.sql

# or interactive
psql -U postgres
CREATE DATABASE sanshrita;
\c sanshrita
\i src/models/databse.sql
```

Verify: `psql -U postgres -d sanshrita -c "\dt"` and `SELECT * FROM roles;` → 3 rows.

If `.env` not picked up, `src/db/postgress.js` fallback is `vedansh` password and `sanshrita` DB. Prefer `src/config/.env`.

### Seeding — fake/test data (replaces old `postgre.md` step 2)

For a **test/demo** DB without manual entry, use the seeder `src/models/testdata.js` (597 lines). It reads `src/config/.env` via `src/config/env.js` and populates ~10k rows in one transaction.

**What it creates (per run, idempotent only on empty DB — re-running duplicates):**

| Table | Rows | Notes |
|-------|------|-------|
| `institutes` | 4 | RGIT, SCCM, NIAS, IMSBS |
| `programs` | 24 | B.Tech/MBA/BBA/BCA/MCA etc. per institute |
| `subjects` | ~200+ distinct | Deduped by `institute+name`, code = `XXXX999` |
| `program_subjects` | ~600+ | Semester mapping |
| `academic_sessions` | 24 | 4 slugs × 6 terms (2022-25 odd/even) |
| `users` | 4000 | 20 admins (5×4), 800 teachers (200×4), 3180 students (795×4) — password `Password@123` (bcrypt 10) |
| `user_roles` | 4000 | role_id 1 admin / 2 teacher / 3 student |
| `teachers` | 800 | random `DEPARTMENTS` |
| `students` | 3180 | `roll_no = SLUG202X####` |
| `lectures` | 2000 | 500×4 institutes, random teacher/session/program/subject, `room_number` in `ROOMS`, status weighted completed/scheduled/cancelled |
| `attendance` | ~60k+ | Only for `completed` lectures, 40 students/lecture, 85% present / 5% late / 10% absent, `marked_by` + `confidence_score` |
| `announcements` | 60 | 15 ×4 institutes, by admin/teacher, `visible_to` all/student/teacher |

Total ≈ 70k rows.

**Run:**

```bash
# 1. ensure .env
cp src/config/.env.example src/config/.env
# edit PG_HOST/PORT/USER/PASSWORD/DATABASE

# 2. ensure schema exists (see above)

# 3. seed (from repo root!)
npm run seed
# or
node src/models/testdata.js
# or with custom DB
PG_DATABASE=sanshrita npm run seed

# 4. verify
npm run seed:check
# or
psql -U postgres -d sanshrita -c "SELECT count(*) FROM users; SELECT count(*) FROM lectures;"
```

**Credentials for seeded users:**
- Admins: `admin1@rgit.edu.in` … `admin5@imsbs.edu.in`
- Teachers/students: `firstname.lastname{idx}@<slug>.edu.in` e.g. `aarav.sharma1@rgit.edu.in`
- Password for **all**: `Password@123`
- Login test: `POST /auth/login { "email":"admin1@rgit.edu.in","password":"Password@123" }`

**Reset:** Seeder is not idempotent — to re-seed, recreate DB:

```bash
psql -U postgres -c "DROP DATABASE sanshrita; CREATE DATABASE sanshrita;"
psql -U postgres -d sanshrita -f src/models/databse.sql
npm run seed
```

**Troubleshooting:** If `SASL` / `password authentication failed`, check `src/config/.env` `PG_PASSWORD` and compare with `psql -U postgres` password. The seeder pools via `pg.Pool` same as app. See `docs/database.md#seeding-fake-test-data` for deeper internals and `src/db/postgress.js` fallback.

## Redis

- Windows: use WSL, `sudo service redis-server start`, `redis-cli ping`
- Mac: `brew services start redis`
- Linux: `sudo systemctl start redis`

BullMQ queue `avatar-processing` uses `REDIS_URL`.

## Docker

`docker.yaml` (compose file named `docker.yaml`, not `docker-compose.yaml`) and `dockerfile`:

```bash
docker compose -f docker.yaml up --build
# app at localhost:3000, postgres at edtech-postgres:5432, redis at redis:6379
```

Compose env is hardcoded (PG sanshrita, JWT placeholder). Update `JWT_SECRET` before prod. Volumes persist `postgres_data`, `redis_data`, and bind mount `.:/app`.

Note: `dockerfile` previously had duplicate `CMD`; fixed to single `CMD ["node","src/app.js"]`. Worker should be separate service if needed (add to compose).

## Scripts (package.json)

| Script | Command | Notes |
|--------|---------|-------|
| `npm run dev` | `nodemon src/app.js` | Auto-restart, starts HTTP + socket client, health at /health |
| `npm start` | `node src/app.js` | Prod |
| `npm run worker` | `node src/worker/worker.js` | Central manager (avatar + pdf), socket server 4500 |
| `npm run worker:avatar` | `node src/worker/avatar.worker.js` | Deprecated shim → worker.js |
| `npm run build` | `tsc` | Emits to `dist/` (TS config unused at runtime) |
| `npm test` | `node --test test/**/*.test.js` | Runs offline mocks |
| `npm run test:watch` | `node --test --watch ...` | Watch |

## New Architecture Notes

- **App ↔ Worker socket:** `app.js` (SocketClient) connects to `worker.js` (SocketServer) at `WORKER_SOCKET_HOST:PORT` (default 127.0.0.1:4500) with heartbeat 15s/45s and exponential backoff reconnect. Either can start first.
- **Health:** `GET /health` includes `dependencies {redis, postgres, worker}` and `workers`. `GET /health/detailed` full snapshot, `GET /workers/status` worker socket.
- **Resilience:** Redis/PG have single retry loops with backoff (no per-request storms). Requests return 503 `SERVICE_UNAVAILABLE` when deps down. See [Recovery](recovery.md), [Failure Handling](failure-handling.md), [Workers](workers.md), [Socket](socket.md).
- **Adding workers:** See [Workers](workers.md) – create `src/worker/workers/*.worker.js` + one `registry.register` line.

## Postgres fake data (test app)

This project is a **test/demo app** — the DB is populated via `postgre.md` → now `docs/database.md#seeding-fake-test-data`. TL;DR: `psql \i databse.sql` creates empty schema, then `npm run seed` ( `src/models/testdata.js` ) creates ~70k rows of *fake* institutes/programs/users/lectures/attendance/announcements. Login with any seeded `*@*.edu.in` / `Password@123`. See [Database → Seeding](database.md#seeding-fake-test-data).

## Gotchas (fixed)

- **CWD must be repo root** - storage paths break otherwise.
- **Worker separate** - not started by `npm run dev`.
- **`.env` location** - is `src/config/.env`, not root. `src/config/env.js` loads from `import.meta.dirname/.env`.
- **TS config** - present but app runs directly via ESM, `tsc` only for `dist/`.
- **Avatar bug fixed** - `findAvatarByUserId` used hardcoded UUID, now uses param.
- **Login bug fixed** - `sanitizeUser(user, roles)` used undefined `roles`, now `user.roles`; refresh now returns 401 not 500 for bad token.
- **Rate limiter fixed** - was `import('../config/redis')` + `module.exports`, now ESM with lazy redis.
- **Server.js** - was CommonJS `require('./src/app')`, now ESM re-export.
- **Package scripts** - were `nodemon app.js` / `node app.js` (wrong path), now `src/app.js`.

## Legacy docs

- `postgre.md` and `how_to_run.md` at root now redirect here — their old profanity/typo steps are consolidated above. See `docs/database.md#seeding-fake-test-data` for seeder internals.
- `src/db/dbTest.js` — snippet to query avatar, not used.

## Storage

```
src/storage/
  raw/         # temp uploads (gitignored)
  processed/   # worker outputs 40/150/400/800 WebP per user (gitignored)
src/storage.example/  # placeholder with avatar/assignments examples
```

`.gitignore` covers `/src/storage`, `/storage`, `node_modules`, `/dist`, `src/config/.env`.
