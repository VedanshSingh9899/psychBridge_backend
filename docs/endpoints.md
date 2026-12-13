# API Endpoints

Base URL: `http://localhost:3000` (or `HOST:PORT` from env). All routes respect optional `API_PREFIX` (default `""`). e.g. if `API_PREFIX=/api` then auth becomes `/api/auth`.

---

## Core / Health

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/` | No | Returns `Hello World!` text (plain). |
| GET | `/health` | No | Health check. Returns `{ success:true, status:"ok", uptime:number }`. |
| POST | `/` | No | Echo endpoint. Body is returned as `{"message":"data received successfully","recivedData":<body>}`. Note: field name has typo `recivedData` (intentional, kept for compat). |
| * | `*` (unmatched) | No | 404 JSON `{ success:false, error:{ code:"NOT_FOUND", message:"Route <method> <url> not found"}}` |

**Error handler:** Multer/fileFilter errors bubble to central handler -> `400 { success:false, error:{ code, message }}`.

---

## Auth (`/auth`)

Mounted at `${API_PREFIX}/auth` via `src/routes/auth.routes.js`.

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | `/auth/signup/send-otp` | No | Generate & store OTP for signup (needs `email`, `institute_id`, `role`). Validates role & institute, checks email not taken, stores hash in Redis, sends email via nodemailer (currently commented). Returns `200 { success:true, message:"OTP sent successfully"}`. |
| POST | `/auth/signup/verify-otp` | No | Verify OTP then create user. Calls `otp.services.verifyOtp` -> `auth.services.signup` inside transaction (insert `users`, `user_roles`, student/teacher profile). Returns tokens. |
| POST | `/auth/forgot-password/send-otp` | No | Password reset OTP for an **existing** account. Body: `{ email }`. Stores hash in Redis key `pwreset:${email}` (5 min TTL) and emails it. Errors: `404 ACCOUNT_NOT_FOUND`, `410 OTP_EXPIRED`. |
| POST | `/auth/forgot-password/verify-otp` | No | Verify reset OTP + set new password. Body: `{ email, otp, password }` (min 8 chars). Updates `users.password_hash`, nulls `refresh_token` (kills active sessions), deletes the Redis key. |
| POST | `/auth/google` | No | **Space reserved for Google OAuth.** While `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` are unset returns `200 { success:true, message:"Google OAuth is reserved but not configured", data:{ authUrl:null, nextStep:"Set GOOGLE_CLIENT_ID…" }}`. With config: returns the real consent URL `{ authUrl }`. |
| GET | `/auth/google/callback` | No | **Google OAuth callback — space reserved.** Currently answers `501 { code:"GOOGLE_NOT_IMPLEMENTED" }`. Implementation steps are stubbed & commented in `src/services/auth/google.auth.services.js`; routes/controller/env are already wired. |
| POST | `/auth/login` | No | Login with `email` + `password`. Also accepts optional `accessToken`/`refreshToken` in body to short-circuit (if valid, returns user without password). Returns `{ user, tokens { accessToken, refreshToken }}`. |
| POST | `/auth/refresh` | No | Requires `refreshToken` in body. Verifies refresh token, checks `users.refresh_token` matches, rotates tokens. |
| POST | `/auth/logout` | Yes (Bearer) | Blacklists `accessToken` (`blacklisted_tokens` table) and nulls `refresh_token`. |
| GET | `/auth/me` | Yes (Bearer) | Returns current user profile `{ user: sanitizedUser }`. |
| POST | `/auth/forgot-password` | No | Real flow now (delegates to `services/auth/password-reset.services.js`). Body: `{ email }` → sends reset OTP. |
| POST | `/auth/reset-password` | No | Real flow now. Body: `{ email, otp, password }` → verifies OTP and rotates the password. |

> **Note:** `POST /auth/dev/otp` mentioned in older docs does **not** exist in code. If you need it, add a dev-only route.

### Auth middleware
`src/middlewares/auth.middleware.js:authenticate`:
- Requires `Authorization: Bearer <token>`
- Checks `blacklisted_tokens` via `isTokenBlacklisted`
- Calls `verifyAccessToken` (checks `token_type==='access'` and `JWT_SECRET`)
- On failure returns `401 { success:false, error:{ code:"NOT_AUTHENTICATED"|"TOKEN_BLACKLISTED"|"INVALID_TOKEN" }}`

Auxiliary helpers `authorize(...roles)` and `requireSameInstitute` exist but are currently unused.

### Request / Response examples

#### POST `/auth/signup/send-otp`
```json
// Request - body (otpType is injected by otpType('signup') middleware, but you may send it)
{
  "email": "user@example.com",
  "institute_id": "uuid",
  "role": "student",          // admin|teacher|student
  "phone": "optional",
  "profile": {},
  "password": "optional-at-this-stage"
}
// Response 200
{ "success": true, "message": "OTP sent successfully", "success": true }
// Errors: 400 VALIDATION_ERROR / INVALID_ROLE / ROLE_NOT_FOUND / INSTITUTE_NOT_FOUND
//         409 EMAIL_ALREADY_EXISTS
//         500 SIGNUP_FAILED / OTP_STORAGE_ERROR
```

#### POST `/auth/signup/verify-otp`
```json
// Request
{
  "email": "user@example.com",
  "otp": "123456",
  "password": "securePass123",
  "institute_id": "uuid",   // will be overwritten from Redis stored value
  "role": "student",
  "profile": { "roll_no": "123" }
}
// Success -> via signup -> 200 (currently verifyOtp returns 200, not 201)
{ "success": true, "message": "verified successfully", "user": {...}, "tokens": {...} }
// Errors: 404 OTP_NOT_FOUND, 410 OTP_EXPIRED, 400 OTP_TYPE_MISMATCH, 401 wrong otp, 409 EMAIL_ALREADY_EXISTS, 500 SIGNUP_FAILED
```

#### POST `/auth/login`
```json
// Request
{ "email": "a@b.com", "password": "secret" }
// Or with token short-circuit
{ "accessToken": "eyJ...", "refreshToken": "eyJ..." }

// Response 200
{
  "success": true, "message": "Login successful",
  "user": { "user_id":"...", "email":"a@b.com", "roles":["student"] },
  "tokens": { "accessToken":"...", "refreshToken":"..." }
}
// Errors: 400 VALIDATION_ERROR, 401 INVALID_CREDENTIALS, 403 USER_INACTIVE
```

#### POST `/auth/refresh`
```json
{ "refreshToken": "eyJ..." }
// Response 200
{ "success": true, "message": "Token refreshed", "user": {...}, "tokens": {...} }
// Errors: 400 VALIDATION_ERROR, 401 INVALID_REFRESH_TOKEN
```

#### GET `/auth/me`  (Authorization: Bearer <accessToken>)
```json
// Response 200
{ "success": true, "message": "User profile fetched", "user": { "user_id":"...", "email":"..." } }
// Errors: 401 NOT_AUTHENTICATED / TOKEN_BLACKLISTED / INVALID_TOKEN, 404 USER_NOT_FOUND
```

#### POST `/auth/logout`  (Authorization: Bearer <accessToken>)
```json
// Response 200
{ "success": true, "message": "Logout successful" }
```

#### POST `/auth/forgot-password` & `/auth/reset-password` (stubs)
```json
// Response 200
{ "success": true, "message": "Password reset flow started", "nextStep": "TODO: send OTP for password reset" }
{ "success": true, "message": "Password reset completed", "nextStep": "TODO: verify OTP and reset password" }
```

---

## Avatars (`/avatars`)

Mounted at `${API_PREFIX}/avatars`. Avatar reads, uploads, and deletes require
a Bearer access token and the `:userId` must match the authenticated user's
`user_id`. Requests for another user's avatar return a generic 404. Job status
also requires authentication.

Static serving: `express.static('storage/processed')` also mounted at `/avatars` - files are browsable as `/avatars/<userId>/small.webp` etc.

| Method | Endpoint | Auth (actual) | Description |
|--------|----------|---------------|-------------|
| POST | `/avatars/:userId` | Bearer + owner | Upload avatar. `multipart/form-data` field `avatar`. Multer memory storage, 5MB, JPEG/PNG/WebP only. Saves raw to `src/storage/raw/` and queues BullMQ job. Returns `202 { message, jobId, statusUrl }`. |
| GET | `/avatars/:userId` | Bearer + owner | Streams `small.webp` from `src/storage/processed/<userId>/small.webp`. Sets `Content-Type: image/webp`, `X-Avatar-Path`, `X-Avatar-Updated-At`. 404 if no DB record or file missing. |
| DELETE | `/avatars/:userId` | Bearer + owner | Deletes `src/storage/processed/<userId>/` dir and DB row. Always 200 even if nothing existed. |
| GET | `/avatars/jobs/:jobId/status` | Bearer | BullMQ job status. 404 if job not found else `{ jobId, state, result, failReason }`. States: `waiting` \| `active` \| `completed` \| `failed` etc. |

### Avatar processing (worker)
`src/worker/avatar.worker.js` (run separately: `npm run worker` or `node src/worker/avatar.worker.js`):
- Picks `avatar-processing` job
- Reads raw file, uses `sharp` to resize to 4 sizes: `thumbnail 40x40`, `small 150x150`, `medium 400x400`, `large 800x800`, converts to WebP q85, strips metadata, writes to `src/storage/processed/<userId>/<size>.webp`
- Calls `avatarService.saveProcessedAvatar` -> `upsertAvatar` (stores `file_name`, `file_type WEBP`, `file_path` = dir, `size` JSON)
- Deletes raw file. Concurrency 3.

### Examples

#### POST `/avatars/:userId`
```bash
curl -X POST http://localhost:3000/avatars/123e4567-e89b-12d3-a456-426614174000 \
  -F "avatar=@photo.jpg"
# 202
{ "message":"Upload accepted, processing in background","jobId":"1","statusUrl":"/api/avatar/jobs/1/status" }
# 400 cases:
# { "error":"No file provided" }
# { "success":false, "error":{ "message":"Only JPEG, PNG, WebP allowed" } }
# { "success":false, "error":{ "message":"File too large" } } // >5MB
```

#### GET `/avatars/:userId`
```bash
curl http://localhost:3000/avatars/123e4567 -o avatar.webp
# 200 image/webp stream with headers X-Avatar-Path, X-Avatar-Updated-At
# 404 { "error":"No avatar found for this user" }  or "Avatar image file not found"
```

#### DELETE `/avatars/:userId`
```bash
curl -X DELETE http://localhost:3000/avatars/123e4567
# 200 { "message":"Avatar deleted" }
```

#### GET `/avatars/jobs/:jobId/status`
```json
// 200
{ "jobId":"1", "state":"completed", "result":{"userId":"...","sizes":["thumbnail","small","medium","large"]}, "failReason": null }
// 404 { "error":"Job not found" }
```

---

## Unimplemented / Empty Routes

Files exist but contain no routes:
- `src/routes/admin.routes.js` -> would be `${API_PREFIX}/admin`
- `src/routes/student.routes.js` -> `${API_PREFIX}/student`
- `src/routes/teacher.routes.js` -> `${API_PREFIX}/teacher`
- Controllers for above are stubs. Services in `src/services/student/` and `teacher/` are not wired.

---

## Error format

Success:
```json
{ "success": true, "message": "human", "user": {}, "tokens": {} , ... }
```
`sendSuccess(res, status, message, data)` spreads `data` at top level plus `success`/`message`.

Error (via `sendError` or `authenticate`):
```json
{ "success": false, "error": { "code": "ERROR_CODE", "message": "..." } }
```
HTTP status is `err.statusCode` or 500. Common codes: `VALIDATION_ERROR` 400, `INVALID_ROLE` 400, `ROLE_NOT_FOUND` 400, `INSTITUTE_NOT_FOUND` 400, `EMAIL_ALREADY_EXISTS` 409, `INVALID_CREDENTIALS` 401, `USER_INACTIVE` 403, `INVALID_REFRESH_TOKEN` 401, `USER_NOT_FOUND` 404, `OTP_NOT_FOUND` 404, `OTP_EXPIRED` 410, `NOT_AUTHENTICATED` 401, `INVALID_TOKEN` 401, `TOKEN_BLACKLISTED` 401, `NOT_FOUND` 404.

---

## Environment & Prefix

See `docs/setup.md` for `API_PREFIX` behavior and env vars.

---

## Live-stack validation notes (2026-10-23)

What was verified end-to-end against the running compose stack
(`docker compose up -d --build`, backend on :3000, `PG_*`/`REDIS_URL` wired to the
containerized Postgres/Redis, `HOST=0.0.0.0` so the container answers on the
published port):

- `GET /health` → `status=ok`, `redis=CONNECTED`, `pg=CONNECTED`.
- `GET /api/v1/health` → 404 `NOT_FOUND` (legacy route intentionally not mounted).
- `GET /auth/google` → 200 "Google OAuth is reserved but not configured" (`authUrl: null`).
- Full signup via OTP (`demo.student@example.com`, role `student`) → login →
  `/auth/me` → `/auth/refresh` → logout → access + refresh tokens both rejected after logout.
- Full forgot-password round-trip → password changed, all sessions logged out,
  old password rejected (`401 INVALID_CREDENTIALS`), new password accepted,
  demo password restored afterwards.

 Demo account: `demo.student@example.com` / `SecurePass2026!`
 (institute "psycBridge Demo Institute", auto-seeded by `auth-schema.sql`).

Auth tables live in `backend/auth-schema.sql` (`users`, `institutes`, `roles`,
`user_roles`, `students`, `teachers`, `blacklisted_tokens`, plus
`google_id`/`auth_provider` columns reserved for OAuth). Apply manually with
`psql -U postgres -d psycbridge -f backend/auth-schema.sql`, or let docker
compose mount it as `/docker-entrypoint-initdb.d/02-auth-schema.sql` on a fresh
Postgres volume. The compose DB has Phase-1 talk-now tables (`backend/schema.sql`)
+ these auth tables; the legacy `sanshrita` DB described in comments is not
provisioned anywhere in-repo.

Email is not configured in the stack (`SMTP_HOST` unset), so `sendOtpToEmail`
fails and is swallowed — OTPs are valid in Redis but no email arrives. For manual
testing, read the OTP directly
(`docker exec psycbridge-redis-1 redis-cli HGETALL "email:<address>"` /
`"pwreset:<address>"` and use the `otp` field).

Compose backend env (`docker-compose.yml`): `src/app.js` reads `PG_HOST`,
`PG_PORT`, `PG_USER`, `PG_PASSWORD`, `PG_DATABASE` — `DATABASE_URL` alone is
ignored, so all five plus `REDIS_URL` and `HOST=0.0.0.0` are set explicitly.
