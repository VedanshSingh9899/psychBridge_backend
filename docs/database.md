# Database Schema

> This document describes the legacy academic schema in
> `src/models/databse.sql`. The current Phase 1.5 Talk Now schema is
> [`../schema.sql`](../schema.sql); do not apply both files to the same
> database unless you intentionally run both product areas together.

## Overview

PostgreSQL database with UUID primary keys, foreign key constraints, and indexes for performance.

Run `src/models/databse.sql` against your PostgreSQL instance to initialize.

## Tables

### Core Tables

#### `institutes`
| Column | Type | Constraints |
|--------|------|-------------|
| institute_id | UUID | PK, DEFAULT uuid_generate_v4() |
| name | TEXT | NOT NULL |
| type | TEXT | |
| status | TEXT | DEFAULT 'active' |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |

#### `users`
| Column | Type | Constraints |
|--------|------|-------------|
| user_id | UUID | PK, DEFAULT uuid_generate_v4() |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| email | TEXT | NOT NULL, UNIQUE |
| password_hash | TEXT | NOT NULL |
| phone | TEXT | |
| status | TEXT | DEFAULT 'active' |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |
| refresh_token | TEXT | |

#### `roles`
| Column | Type | Constraints |
|--------|------|-------------|
| role_id | SERIAL | PK |
| role_name | TEXT | UNIQUE, NOT NULL |

**Seed data**: `admin`, `teacher`, `student`

#### `user_roles`
| Column | Type | Constraints |
|--------|------|-------------|
| user_role_id | UUID | PK, DEFAULT uuid_generate_v4() |
| user_id | UUID | NOT NULL, FK → users.user_id (CASCADE) |
| role_id | INT | NOT NULL, FK → roles.role_id (CASCADE) |
| | | UNIQUE (user_id, role_id) |

### Profile Tables

#### `students`
| Column | Type | Constraints |
|--------|------|-------------|
| student_id | UUID | PK, DEFAULT uuid_generate_v4() |
| user_id | UUID | NOT NULL, UNIQUE, FK → users.user_id (CASCADE) |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| program_id | UUID | FK → programs.program_id (SET NULL) |
| roll_no | TEXT | |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |

#### `teachers`
| Column | Type | Constraints |
|--------|------|-------------|
| teacher_id | UUID | PK, DEFAULT uuid_generate_v4() |
| user_id | UUID | NOT NULL, UNIQUE, FK → users.user_id (CASCADE) |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| department | TEXT | |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |

### Academic Tables

#### `programs`
| Column | Type | Constraints |
|--------|------|-------------|
| program_id | UUID | PK, DEFAULT uuid_generate_v4() |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| name | TEXT | NOT NULL |
| duration_years | INT | |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |

#### `subjects`
| Column | Type | Constraints |
|--------|------|-------------|
| subject_id | UUID | PK, DEFAULT uuid_generate_v4() |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| name | TEXT | NOT NULL |
| code | TEXT | |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |

#### `program_subjects`
| Column | Type | Constraints |
|--------|------|-------------|
| program_subject_id | UUID | PK, DEFAULT uuid_generate_v4() |
| program_id | UUID | NOT NULL, FK → programs.program_id (CASCADE) |
| subject_id | UUID | NOT NULL, FK → subjects.subject_id (CASCADE) |
| semester | INT | |
| | | UNIQUE (program_id, subject_id) |

#### `academic_sessions`
| Column | Type | Constraints |
|--------|------|-------------|
| session_id | UUID | PK, DEFAULT uuid_generate_v4() |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| name | TEXT | NOT NULL |
| start_date | DATE | |
| end_date | DATE | |

#### `lectures`
| Column | Type | Constraints |
|--------|------|-------------|
| lecture_id | UUID | PK, DEFAULT uuid_generate_v4() |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| subject_id | UUID | NOT NULL, FK → subjects.subject_id |
| teacher_id | UUID | NOT NULL, FK → teachers.teacher_id |
| session_id | UUID | NOT NULL, FK → academic_sessions.session_id |
| program_id | UUID | NOT NULL, FK → programs.program_id |
| lecture_date | DATE | NOT NULL |
| start_time | TIME | NOT NULL |
| end_time | TIME | NOT NULL |
| room_number | TEXT | |
| status | TEXT | DEFAULT 'scheduled' |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |

#### `attendance`
| Column | Type | Constraints |
|--------|------|-------------|
| attendance_id | UUID | PK, DEFAULT uuid_generate_v4() |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| lecture_id | UUID | NOT NULL, FK → lectures.lecture_id (CASCADE) |
| user_id | UUID | NOT NULL, FK → users.user_id (CASCADE) |
| status | TEXT | NOT NULL, CHECK ('present','absent','late') |
| marked_by | TEXT | |
| confidence_score | NUMERIC | |
| timestamp | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |
| | | UNIQUE (lecture_id, user_id) |

### Communication Tables

#### `announcements`
| Column | Type | Constraints |
|--------|------|-------------|
| announcement_id | UUID | PK, DEFAULT uuid_generate_v4() |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| posted_by | UUID | NOT NULL, FK → users.user_id (CASCADE) |
| title | TEXT | NOT NULL |
| content | TEXT | NOT NULL |
| visible_to | TEXT | NOT NULL, CHECK ('student','teacher','all') |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |
| expires_at | TIMESTAMPTZ | |

### Goals & Progress

#### `goal_status` (lookup)
| Column | Type | Constraints |
|--------|------|-------------|
| status_id | SERIAL | PK |
| status_name | TEXT | UNIQUE, NOT NULL |

**Seed data**: `in progress`, `completed`, `deferred`, `cancelled`, `late`

#### `personal_goals`
| Column | Type | Constraints |
|--------|------|-------------|
| goal_id | UUID | PK, DEFAULT uuid_generate_v4() |
| institute_id | UUID | NOT NULL, FK → institutes.institute_id (CASCADE) |
| user_id | UUID | NOT NULL, FK → users.user_id (CASCADE) |
| goal_title | TEXT | |
| description | TEXT | |
| created_at | TIMESTAMPTZ | DEFAULT CURRENT_TIMESTAMP |
| target_date | DATE | |
| goal_status | INT | FK → goal_status.status_id |
| metadata | JSONB | |

### Media & Security

#### `user_avatar`
| Column | Type | Constraints |
|--------|------|-------------|
| avatar_id | UUID | PK, DEFAULT gen_random_uuid() |
| user_id | UUID | NOT NULL, UNIQUE, FK → users.user_id (CASCADE) |
| file_name | TEXT | NOT NULL |
| file_type | TEXT | NOT NULL, DEFAULT 'WEBP' |
| file_path | TEXT | |
| size | JSONB | NOT NULL |
| created_at | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP |

#### `blacklisted_tokens`
| Column | Type | Constraints |
|--------|------|-------------|
| token | TEXT | NOT NULL, UNIQUE |
| created_at | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP |

## Indexes

```sql
CREATE INDEX idx_users_institute ON users(institute_id);
CREATE INDEX idx_lectures_institute_date ON lectures(institute_id, lecture_date);
CREATE INDEX idx_attendance_lecture ON attendance(lecture_id);
CREATE INDEX idx_attendance_student ON attendance(user_id);
```

## Entity Relationships

```
institutes (1) ──< (N) users
users (1) ──< (N) user_roles > (N) ──< (1) roles
users (1) ──< (1) students
users (1) ──< (1) teachers
institutes (1) ──< (N) programs
programs (N) ──< (N) subjects (via program_subjects)
institutes (1) ──< (N) academic_sessions
institutes (1) ──< (N) lectures
lectures (1) ──< (N) attendance
institutes (1) ──< (N) announcements
institutes (1) ──< (N) personal_goals
users (1) ──< (1) user_avatar
```

## Common Queries

### Get user with roles and institute
```sql
SELECT u.*, i.name as institute_name, ARRAY_AGG(r.role_name) as roles
FROM users u
JOIN institutes i ON u.institute_id = i.institute_id
LEFT JOIN user_roles ur ON u.user_id = ur.user_id
LEFT JOIN roles r ON ur.role_id = r.role_id
WHERE u.user_id = $1
GROUP BY u.user_id, i.institute_id;
```

### Get lectures for a student's program
```sql
SELECT l.*, s.name as subject_name, t.name as teacher_name
FROM lectures l
JOIN subjects s ON l.subject_id = s.subject_id
JOIN teachers t ON l.teacher_id = t.teacher_id
JOIN students st ON st.program_id = l.program_id
WHERE st.user_id = $1
AND l.lecture_date >= CURRENT_DATE
ORDER BY l.lecture_date, l.start_time;
```

### Attendance stats for a student
```sql
SELECT
  COUNT(*) FILTER (WHERE status = 'present') as present,
  COUNT(*) FILTER (WHERE status = 'absent') as absent,
  COUNT(*) FILTER (WHERE status = 'late') as late
FROM attendance
WHERE user_id = $1;
```

## Environment-Specific Notes

| Environment | Database Name | Notes |
|-------------|---------------|-------|
| Development | `sanshrita` | Default in `env.js` |
| Alternative | `edtech` | See `.env.example` |
| Production | (configure) | Use strong passwords, SSL, connection pooling |

## Seeding — Fake/Test Data

> Canonical seeder: `src/models/testdata.js` (run: `npm run seed` or `node src/models/testdata.js`). See `docs/setup.md#seeding--faketest-data` for quick start. Details below.

### How seeding works

1. **Config:** Reads `src/config/env.js` (which loads `src/config/.env`) for `PG_HOST/PORT/USER/PASSWORD/DATABASE`. Fallback `vedansh`/`sanshrita`.
2. **Transaction:** `BEGIN` → all inserts → `COMMIT`. On error `ROLLBACK` and `process.exit(1)`. Uses `pool.connect()` single client.
3. **Batch helper:** `batchInsert(client, table, cols, rows, chunkSize=500)` builds multi-row `INSERT` with `$1,$2…` placeholders (chunked to avoid max params). `attendance` uses 300.
4. **Helpers:** `uid()` → `crypto.randomUUID()`, `pick(arr)`, `rand(min,max)`, `randDate`, `randTime` (8-17h, 60/90 min).
5. **Reference data:** `INSTITUTES` (4), `PROGRAMS` (per slug, 24 total), `SUBJECTS` (per program code × semester, deduped by `institute|name`), `SESSIONS` (6 terms 2022-25), `FIRST_NAMES`/`LAST_NAMES` (100), `DEPARTMENTS`, `ROOMS`, `ANNOUNCEMENTS` (15), `MARKED_BY`.

### What is seeded (row counts)

- **Institutes:** 4 (`rgit`, `sccm`, `nias`, `imsbs`)
- **Programs:** 24 (e.g. CSE, ECE, BBA, MBA)
- **Subjects + program_subjects:** ~200 subjects, ~600 mappings. Subject code auto `XXXX999`.
- **Academic sessions:** 24 (6×4)
- **Users:** 4000 (20 admins, 800 teachers, 3180 students). Hash = `bcrypt.hash("Password@123",10)` shared.
- **user_roles:** 4000
- **Teachers/students:** 800 / 3180 with random department / program + `roll_no`.
- **Lectures:** 2000 (500 per institute) random program/subject/teacher/session/room/date/status (weighted).
- **Attendance:** only `completed` lectures × 40 students → ~60k rows, 85% present, status `present` 0.75-0.99 confidence.
- **Announcements:** 60 (15×4) with `visible_to` and `expires_at` +7-60d.

Seed prints a summary table and exits via `pool.end()`.

### Running

```bash
npm run seed
psql -U postgres -d sanshrita -c "SELECT 'users='||count(*) FROM users;"
# login with seeded creds
curl -X POST http://localhost:3000/auth/login -H "Content-Type: application/json" \
  -d '{"email":"admin1@rgit.edu.in","password":"Password@123"}'
```

### Caveats / test-app notes

- **Not idempotent** — running twice duplicates. Drop/recreate DB to re-seed (see `setup.md`).
- **This is test data** — suitable for local/demo, not prod. Password is known, emails are synthetic `@<slug>.edu.in`.
- **Foreign keys:** All inserts respect `institutes → programs → subjects → lectures → attendance` order; `ON DELETE CASCADE` is defined.
- **Spelling:** File is intentionally `databse.sql` (old typo) — keep name to avoid breaking `\i` in `postgre.md` → `setup.md`.
- **Old docs:** `postgre.md` steps 5-8 (`psql CREATE DATABASE \i`) are now in `setup.md`. Step “go to src/db/postgress.js line 6” is obsolete — use `src/config/.env`.

## Migration Strategy

No migration tool currently. For schema changes:
1. Update `src/models/databse.sql`
2. Apply manually or via script in deployment
3. For production: use a proper migration tool (e.g., `node-pg-migrate`)
4. Re-seed via `npm run seed` on a fresh DB after schema change (adjust seeder cols if needed).