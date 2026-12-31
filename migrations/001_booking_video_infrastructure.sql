-- ============================================================================
-- Migration 001: PsycBridge Booking & Video Session Infrastructure
-- ============================================================================
-- Idempotent, non-destructive PostgreSQL 16+ migration.
-- Safe to run on existing production databases:
--   - Reuses existing `practitioner_availability_slots` and `consultation_bookings`
--   - Does NOT touch `payment_orders` or destroy/truncate existing rows
--   - Adds DB-level non-overlapping booking exclusion constraint (btree_gist)
--   - Adds `booking_status_history`, `video_sessions`, and `video_session_events`
--
-- Manual execution (Render Postgres / local psql):
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f backend/migrations/001_booking_video_infrastructure.sql
-- ============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "btree_gist";

-- Ensure shared updated_at trigger helper exists
CREATE OR REPLACE FUNCTION set_row_updated_at()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ----------------------------------------------------------------------------
-- 1. Upgrade `practitioner_availability_slots` (support client service modes & blackouts)
-- ----------------------------------------------------------------------------
ALTER TABLE practitioner_availability_slots
  ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE practitioner_availability_slots
  ADD COLUMN IF NOT EXISTS timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Kolkata';
ALTER TABLE practitioner_availability_slots
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

ALTER TABLE practitioner_availability_slots
  DROP CONSTRAINT IF EXISTS practitioner_availability_slots_modality_check;
ALTER TABLE practitioner_availability_slots
  ADD CONSTRAINT practitioner_availability_slots_modality_check
  CHECK (modality IN (
    'online',
    'offline',
    'at_home',
    'any',
    'online_chat_audio',
    'online_video',
    'in_person',
    'hybrid'
  ));

DROP TRIGGER IF EXISTS trg_availability_slots_updated_at ON practitioner_availability_slots;
CREATE TRIGGER trg_availability_slots_updated_at
  BEFORE UPDATE ON practitioner_availability_slots
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

CREATE INDEX IF NOT EXISTS idx_availability_practitioner_day
  ON practitioner_availability_slots(practitioner_id, day_of_week)
  WHERE is_active = TRUE AND day_of_week IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_availability_practitioner_date
  ON practitioner_availability_slots(practitioner_id, specific_date)
  WHERE is_active = TRUE AND specific_date IS NOT NULL;

-- ----------------------------------------------------------------------------
-- 2. Upgrade `consultation_bookings` (lifecycle timestamps, expiration, concurrency lock)
-- ----------------------------------------------------------------------------
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS confirmed_at TIMESTAMPTZ;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMPTZ;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS cancelled_by_account_id UUID;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS cancellation_reason VARCHAR(500);
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS expired_at TIMESTAMPTZ;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS no_show_at TIMESTAMPTZ;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS reminder_sent_at TIMESTAMPTZ;
ALTER TABLE consultation_bookings
  ADD COLUMN IF NOT EXISTS version INT NOT NULL DEFAULT 1;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'fk_consultation_bookings_cancelled_by'
  ) THEN
    ALTER TABLE consultation_bookings
      ADD CONSTRAINT fk_consultation_bookings_cancelled_by
      FOREIGN KEY (cancelled_by_account_id) REFERENCES accounts(id) ON DELETE SET NULL;
  END IF;
END $$;

ALTER TABLE consultation_bookings
  DROP CONSTRAINT IF EXISTS consultation_bookings_status_check;
ALTER TABLE consultation_bookings
  ADD CONSTRAINT consultation_bookings_status_check
  CHECK (status IN (
    'pending_payment',
    'requested',
    'confirmed',
    'in_progress',
    'completed',
    'cancelled_by_seeker',
    'cancelled_by_practitioner',
    'no_show',
    'expired'
  ));

ALTER TABLE consultation_bookings
  DROP CONSTRAINT IF EXISTS consultation_bookings_version_check;
ALTER TABLE consultation_bookings
  ADD CONSTRAINT consultation_bookings_version_check
  CHECK (version >= 1);

-- Prevent overlapping active bookings for the same practitioner at the database engine level
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'excl_consultation_bookings_no_overlap'
  ) THEN
    ALTER TABLE consultation_bookings
      ADD CONSTRAINT excl_consultation_bookings_no_overlap
      EXCLUDE USING gist (
        practitioner_id WITH =,
        tstzrange(scheduled_start_at, scheduled_end_at, '[)') WITH &&
      )
      WHERE (status IN ('pending_payment', 'requested', 'confirmed', 'in_progress'));
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_bookings_expiration
  ON consultation_bookings(expires_at)
  WHERE status IN ('pending_payment', 'requested') AND expires_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_bookings_reminder
  ON consultation_bookings(scheduled_start_at)
  WHERE status = 'confirmed' AND reminder_sent_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_bookings_practitioner_status_time
  ON consultation_bookings(practitioner_id, status, scheduled_start_at DESC);

CREATE INDEX IF NOT EXISTS idx_bookings_seeker_status_time
  ON consultation_bookings(seeker_account_id, status, scheduled_start_at DESC)
  WHERE seeker_account_id IS NOT NULL;

-- ----------------------------------------------------------------------------
-- 3. New table: `booking_status_history` (immutable booking state transition ledger)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS booking_status_history (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  booking_id      UUID NOT NULL REFERENCES consultation_bookings(id) ON DELETE CASCADE,
  from_status     VARCHAR(28)
                  CHECK (from_status IS NULL OR from_status IN (
                    'pending_payment',
                    'requested',
                    'confirmed',
                    'in_progress',
                    'completed',
                    'cancelled_by_seeker',
                    'cancelled_by_practitioner',
                    'no_show',
                    'expired'
                  )),
  to_status       VARCHAR(28) NOT NULL
                  CHECK (to_status IN (
                    'pending_payment',
                    'requested',
                    'confirmed',
                    'in_progress',
                    'completed',
                    'cancelled_by_seeker',
                    'cancelled_by_practitioner',
                    'no_show',
                    'expired'
                  )),
  changed_by_id   UUID REFERENCES accounts(id) ON DELETE SET NULL,
  changed_by_role VARCHAR(24) NOT NULL DEFAULT 'system'
                  CHECK (changed_by_role IN (
                    'seeker',
                    'practitioner',
                    'clinical_reviewer',
                    'super_admin',
                    'system',
                    'worker'
                  )),
  reason          VARCHAR(500),
  metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_booking_status_history_booking
  ON booking_status_history(booking_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_booking_status_history_actor
  ON booking_status_history(changed_by_id, created_at DESC)
  WHERE changed_by_id IS NOT NULL;

-- ----------------------------------------------------------------------------
-- 4. New table: `video_sessions` (provider-agnostic video session lifecycle)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS video_sessions (
  id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  booking_id             UUID NOT NULL REFERENCES consultation_bookings(id) ON DELETE CASCADE,
  seeker_account_id      UUID REFERENCES accounts(id) ON DELETE SET NULL,
  practitioner_id        UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE RESTRICT,
  room_id                VARCHAR(64) NOT NULL UNIQUE,
  provider               VARCHAR(32) NOT NULL DEFAULT 'placeholder',
  provider_session_id    VARCHAR(160),
  provider_room_url      VARCHAR(512),
  internal_join_path     VARCHAR(255) NOT NULL,
  internal_join_url      VARCHAR(512) NOT NULL,
  status                 VARCHAR(24) NOT NULL DEFAULT 'created'
                         CHECK (status IN (
                           'created',
                           'ready',
                           'active',
                           'ended',
                           'expired',
                           'cancelled',
                           'failed'
                         )),
  scheduled_start_at     TIMESTAMPTZ NOT NULL,
  scheduled_end_at       TIMESTAMPTZ NOT NULL,
  join_window_starts_at  TIMESTAMPTZ NOT NULL,
  expires_at             TIMESTAMPTZ NOT NULL,
  started_at             TIMESTAMPTZ,
  ended_at               TIMESTAMPTZ,
  duration_sec           INT CHECK (duration_sec IS NULL OR duration_sec >= 0),
  seeker_joined_at       TIMESTAMPTZ,
  practitioner_joined_at TIMESTAMPTZ,
  ended_by_account_id    UUID REFERENCES accounts(id) ON DELETE SET NULL,
  end_reason             VARCHAR(160),
  last_provider_error    VARCHAR(500),
  provider_retry_count   SMALLINT NOT NULL DEFAULT 0 CHECK (provider_retry_count >= 0),
  provider_metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
  cleaned_up_at          TIMESTAMPTZ,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_video_session_window CHECK (scheduled_end_at > scheduled_start_at),
  CONSTRAINT chk_video_session_expiry CHECK (expires_at > join_window_starts_at)
);

-- At most one active/live video session per booking (failed/cancelled/expired rows may be superseded)
CREATE UNIQUE INDEX IF NOT EXISTS uq_video_sessions_active_booking
  ON video_sessions(booking_id)
  WHERE status NOT IN ('failed', 'cancelled', 'expired');

CREATE UNIQUE INDEX IF NOT EXISTS uq_video_sessions_provider_session
  ON video_sessions(provider, provider_session_id)
  WHERE provider_session_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_video_sessions_booking
  ON video_sessions(booking_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_video_sessions_participants
  ON video_sessions(practitioner_id, seeker_account_id, status);

CREATE INDEX IF NOT EXISTS idx_video_sessions_expiry
  ON video_sessions(expires_at)
  WHERE status IN ('created', 'ready', 'active');

CREATE INDEX IF NOT EXISTS idx_video_sessions_cleanup
  ON video_sessions(status, expires_at)
  WHERE cleaned_up_at IS NULL AND status IN ('ended', 'expired', 'cancelled', 'failed');

DROP TRIGGER IF EXISTS trg_video_sessions_updated_at ON video_sessions;
CREATE TRIGGER trg_video_sessions_updated_at
  BEFORE UPDATE ON video_sessions
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

-- ----------------------------------------------------------------------------
-- 5. New table: `video_session_events` (append-only session lifecycle events)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS video_session_events (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  video_session_id UUID NOT NULL REFERENCES video_sessions(id) ON DELETE CASCADE,
  booking_id       UUID NOT NULL REFERENCES consultation_bookings(id) ON DELETE CASCADE,
  event_type       VARCHAR(48) NOT NULL
                   CHECK (event_type IN (
                     'session_created',
                     'provider_room_provisioned',
                     'provider_error',
                     'participant_authorized',
                     'participant_joined',
                     'participant_left',
                     'session_started',
                     'session_ended',
                     'session_expired',
                     'session_cancelled',
                     'session_cleaned_up',
                     'provider_room_closed',
                     'token_issued'
                   )),
  actor_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  actor_role       VARCHAR(24) NOT NULL DEFAULT 'system'
                   CHECK (actor_role IN (
                     'seeker',
                     'practitioner',
                     'clinical_reviewer',
                     'super_admin',
                     'system',
                     'worker'
                   )),
  idempotency_key  VARCHAR(128) UNIQUE,
  payload          JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_video_session_events_session
  ON video_session_events(video_session_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_video_session_events_booking
  ON video_session_events(booking_id, created_at ASC);

COMMIT;
