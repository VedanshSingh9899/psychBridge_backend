-- ============================================================================
-- psycBridge — Complete Production PostgreSQL Schema (Built From Scratch)
-- ============================================================================
-- Architecture : Decoupled Backend API Service (PostgreSQL 16+ = Source of Truth,
--                Redis 7+ = Ephemeral Queues, Presence, Rate Limits & Hashed OTPs)
-- Security     : VibeSec Hardened — UUIDv4 PKs everywhere (anti-IDOR), hashed
--                refresh token rotation, encrypted PII/KYC & chat columns,
--                append-only audit trail, DPDP Act 2023 & MHCA 2017 compliant.
--
-- Run standalone:
--   psql -h localhost -U postgres -d psycbridge -f backend/psycbridge-schema.sql
-- ============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "citext";
CREATE EXTENSION IF NOT EXISTS "btree_gist";

-- ----------------------------------------------------------------------------
-- Shared updated_at trigger helper
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_row_updated_at()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- DOMAIN 1: ACCOUNTS, AUTH SESSIONS & IMMUTABLE SECURITY AUDIT
-- ============================================================================

CREATE TABLE IF NOT EXISTS accounts (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  primary_role      VARCHAR(24) NOT NULL
                    CHECK (primary_role IN (
                      'seeker',
                      'listener',
                      'practitioner',
                      'coordinator',
                      'clinical_reviewer',
                      'super_admin'
                    )),
  email             CITEXT UNIQUE,
  phone_e164        VARCHAR(16) UNIQUE
                    CHECK (phone_e164 IS NULL OR phone_e164 ~ '^\+[1-9][0-9]{7,14}$'),
  password_hash     TEXT,
  auth_provider     VARCHAR(20) NOT NULL DEFAULT 'otp_only'
                    CHECK (auth_provider IN ('otp_only', 'password', 'google')),
  google_sub        VARCHAR(128) UNIQUE,
  email_verified_at TIMESTAMPTZ,
  phone_verified_at TIMESTAMPTZ,
  status            VARCHAR(20) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'provisional', 'active', 'suspended', 'deactivated')),
  last_login_at     TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- At least one contact identifier or OAuth subject must exist for registered accounts
  CONSTRAINT chk_accounts_identifier CHECK (
    email IS NOT NULL OR phone_e164 IS NOT NULL OR google_sub IS NOT NULL
  )
);

CREATE INDEX IF NOT EXISTS idx_accounts_role_status ON accounts(primary_role, status);

DROP TRIGGER IF EXISTS trg_accounts_updated_at ON accounts;
CREATE TRIGGER trg_accounts_updated_at
  BEFORE UPDATE ON accounts
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

-- Refresh token rotation & session revocation (VibeSec: never store raw tokens)
CREATE TABLE IF NOT EXISTS auth_sessions (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id           UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  token_family_id      UUID NOT NULL DEFAULT gen_random_uuid(),
  refresh_token_sha256 CHAR(64) NOT NULL UNIQUE,
  access_jti           UUID NOT NULL UNIQUE,
  ip_hash              VARCHAR(64),
  user_agent           VARCHAR(255),
  expires_at           TIMESTAMPTZ NOT NULL,
  revoked_at           TIMESTAMPTZ,
  revoke_reason        VARCHAR(64),
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_account_active
  ON auth_sessions(account_id, expires_at)
  WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_auth_sessions_family
  ON auth_sessions(token_family_id);

-- Persistent OTP & Email Verification Link records (NEVER stores plaintext OTPs or raw tokens)
CREATE TABLE IF NOT EXISTS otp_verifications (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id          UUID REFERENCES accounts(id) ON DELETE CASCADE,
  channel             VARCHAR(10) NOT NULL CHECK (channel IN ('email', 'phone')),
  purpose             VARCHAR(24) NOT NULL CHECK (purpose IN ('register_email', 'register_phone', 'login', 'password_reset')),
  target_sha256       CHAR(64) NOT NULL,
  target_masked       VARCHAR(120) NOT NULL,
  otp_hmac            CHAR(64) NOT NULL,
  verify_token_sha256 CHAR(64) UNIQUE,
  attempts            SMALLINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts        SMALLINT NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
  status              VARCHAR(16) NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'verified', 'expired', 'locked', 'superseded')),
  delivery_mode       VARCHAR(16) NOT NULL DEFAULT 'live'
                      CHECK (delivery_mode IN ('live', 'dev_console')),
  delivery_provider   VARCHAR(24),
  ip_hash             VARCHAR(64),
  expires_at          TIMESTAMPTZ NOT NULL,
  verified_at         TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_otp_verifications_account_purpose
  ON otp_verifications(account_id, purpose, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_otp_verifications_target_active
  ON otp_verifications(target_sha256, purpose, created_at DESC)
  WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_otp_verifications_link_token
  ON otp_verifications(verify_token_sha256)
  WHERE verify_token_sha256 IS NOT NULL AND status = 'pending';

-- Append-only security & coordinator break-glass audit log (zero chat bodies ever)
CREATE TABLE IF NOT EXISTS audit_events (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  actor_role       VARCHAR(24) NOT NULL,
  action           VARCHAR(80) NOT NULL,
  target_type      VARCHAR(48) NOT NULL,
  target_id        UUID,
  reason           TEXT,
  metadata         JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_hash          VARCHAR(64),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_target ON audit_events(target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_actor ON audit_events(actor_account_id, created_at DESC);

-- ============================================================================
-- DOMAIN 2: SEEKER ZERO-FRICTION ANONYMOUS ENTRY & POST-HELP CLAIM
-- ============================================================================

CREATE TABLE IF NOT EXISTS seeker_devices (
  id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_fingerprint_sha256 CHAR(64) NOT NULL UNIQUE,
  current_alias             VARCHAR(32) NOT NULL
                            CHECK (length(btrim(current_alias)) BETWEEN 2 AND 32),
  preferred_lang            VARCHAR(16) NOT NULL DEFAULT 'hi',
  gender_pref               VARCHAR(20)
                            CHECK (gender_pref IS NULL OR gender_pref IN ('any', 'female', 'male', 'nonbinary')),
  claimed_account_id        UUID REFERENCES accounts(id) ON DELETE SET NULL,
  last_free_session_at      TIMESTAMPTZ,
  is_blocked                BOOLEAN NOT NULL DEFAULT FALSE,
  blocked_reason            VARCHAR(120),
  created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at                TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_seeker_devices_claimed
  ON seeker_devices(claimed_account_id)
  WHERE claimed_account_id IS NOT NULL;

DROP TRIGGER IF EXISTS trg_seeker_devices_updated_at ON seeker_devices;
CREATE TRIGGER trg_seeker_devices_updated_at
  BEFORE UPDATE ON seeker_devices
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

CREATE TABLE IF NOT EXISTS seeker_profiles (
  account_id              UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  display_alias           VARCHAR(32) NOT NULL,
  avatar_storage_provider VARCHAR(16)
                          CHECK (avatar_storage_provider IS NULL OR avatar_storage_provider IN ('local', 's3', 'gcs')),
  avatar_storage_bucket   VARCHAR(80),
  avatar_object_key       VARCHAR(255),
  avatar_mime_type        VARCHAR(64)
                          CHECK (avatar_mime_type IS NULL OR avatar_mime_type IN ('image/jpeg', 'image/png', 'image/webp')),
  avatar_size_bytes       INT
                          CHECK (avatar_size_bytes IS NULL OR (avatar_size_bytes > 0 AND avatar_size_bytes <= 2097152)),
  avatar_sha256           CHAR(64),
  avatar_source_url       VARCHAR(1024),
  avatar_updated_at       TIMESTAMPTZ,
  preferred_languages     TEXT[] NOT NULL DEFAULT ARRAY['hi', 'en'],
  gender_pref             VARCHAR(20)
                          CHECK (gender_pref IS NULL OR gender_pref IN ('any', 'female', 'male', 'nonbinary')),
  reminders_opt_in        BOOLEAN NOT NULL DEFAULT FALSE,
  data_wipe_requested_at  TIMESTAMPTZ,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_seeker_profiles_updated_at ON seeker_profiles;
CREATE TRIGGER trg_seeker_profiles_updated_at
  BEFORE UPDATE ON seeker_profiles
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

-- ============================================================================
-- DOMAIN 3: SUPERVISED PEER LISTENERS
-- ============================================================================

CREATE TABLE IF NOT EXISTS listener_profiles (
  account_id            UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  display_alias         VARCHAR(40) NOT NULL UNIQUE,
  languages             TEXT[] NOT NULL DEFAULT ARRAY['hi', 'en'],
  supervisor_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  availability_mode     VARCHAR(16) NOT NULL DEFAULT 'full'
                        CHECK (availability_mode IN ('available', 'paused', 'full')),
  daily_capacity        SMALLINT NOT NULL DEFAULT 5 CHECK (daily_capacity BETWEEN 0 AND 15),
  total_sessions_count  INT NOT NULL DEFAULT 0,
  is_approved           BOOLEAN NOT NULL DEFAULT FALSE,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_listener_profiles_updated_at ON listener_profiles;
CREATE TRIGGER trg_listener_profiles_updated_at
  BEFORE UPDATE ON listener_profiles
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

-- ============================================================================
-- DOMAIN 4: PRACTITIONER ONBOARDING, STATUTORY CREDENTIALS & KYC (INDIA)
-- ============================================================================

CREATE TABLE IF NOT EXISTS practitioner_profiles (
  account_id             UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  application_code       VARCHAR(28) UNIQUE,          -- e.g. PB-APP-2026-4819
  provisional_code       VARCHAR(24) UNIQUE,          -- e.g. #PB-PROV-4819
  full_legal_name        VARCHAR(160) NOT NULL,
  public_alias           VARCHAR(60),
  dob                    DATE NOT NULL,
  gender                 VARCHAR(32) NOT NULL,
  base_state             VARCHAR(64) NOT NULL,
  base_city              VARCHAR(80) NOT NULL,
  geo_lat                NUMERIC(8, 5),
  geo_lng                NUMERIC(8, 5),
  linkedin_url           VARCHAR(255),
  is_student_intern      BOOLEAN NOT NULL DEFAULT FALSE,
  category               VARCHAR(80),
  custom_category        VARCHAR(120),
  languages              TEXT[] NOT NULL DEFAULT '{}',
  focus_areas            TEXT[] NOT NULL DEFAULT '{}',
  therapeutic_approaches TEXT[] NOT NULL DEFAULT '{}',
  consultation_mode      VARCHAR(24) NOT NULL DEFAULT 'online_chat_audio'
                         CHECK (consultation_mode IN ('online_chat_audio', 'online_video', 'in_person', 'hybrid', 'online', 'offline', 'at_home')),
  practitioner_tier      VARCHAR(24) NOT NULL DEFAULT 'psychologist'
                         CHECK (practitioner_tier IN ('psychologist', 'psychologist_gold')),
  service_modes          TEXT[] NOT NULL DEFAULT ARRAY['online'],
  at_home_surcharge_inr  INT NOT NULL DEFAULT 1000
                         CHECK (at_home_surcharge_inr BETWEEN 0 AND 15000),
  session_fee_inr        INT NOT NULL DEFAULT 0
                         CHECK (session_fee_inr BETWEEN 0 AND 20000),
  opt_in_talk_now        BOOLEAN NOT NULL DEFAULT TRUE,
  short_bio              VARCHAR(500),
  payout_upi_encrypted   TEXT,
  payout_verified        BOOLEAN NOT NULL DEFAULT FALSE,
  verification_stage     VARCHAR(28) NOT NULL DEFAULT 'draft'
                         CHECK (verification_stage IN (
                           'draft',
                           'submitted',
                           'in_review',
                           'onboarding_call',
                           'verified',
                           'changes_requested',
                           'rejected',
                           'expired_license'
                         )),
  is_publicly_listed     BOOLEAN NOT NULL DEFAULT FALSE,
  availability_mode      VARCHAR(20) NOT NULL DEFAULT 'offline'
                         CHECK (availability_mode IN ('offline', 'available', 'scheduled_only', 'paused', 'full')),
  submitted_at           TIMESTAMPTZ,
  verified_at            TIMESTAMPTZ,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_public_listing_requires_verified CHECK (
    is_publicly_listed = FALSE OR verification_stage = 'verified'
  ),
  CONSTRAINT chk_submitted_requires_category CHECK (
    verification_stage = 'draft' OR (category IS NOT NULL AND btrim(category) <> '')
  )
);

CREATE INDEX IF NOT EXISTS idx_practitioner_stage ON practitioner_profiles(verification_stage, submitted_at);
CREATE INDEX IF NOT EXISTS idx_practitioner_public_search
  ON practitioner_profiles(base_state, session_fee_inr)
  WHERE is_publicly_listed = TRUE;
CREATE INDEX IF NOT EXISTS idx_practitioner_languages ON practitioner_profiles USING GIN (languages);
CREATE INDEX IF NOT EXISTS idx_practitioner_focus ON practitioner_profiles USING GIN (focus_areas);

DROP TRIGGER IF EXISTS trg_practitioner_profiles_updated_at ON practitioner_profiles;
CREATE TRIGGER trg_practitioner_profiles_updated_at
  BEFORE UPDATE ON practitioner_profiles
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

CREATE TABLE IF NOT EXISTS practitioner_credentials (
  id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  practitioner_id          UUID NOT NULL UNIQUE REFERENCES practitioner_profiles(account_id) ON DELETE CASCADE,
  statutory_group          VARCHAR(24) NOT NULL
                           CHECK (statutory_group IN ('NMC', 'RCI', 'NCAHP_OR_ALLIED', 'STUDENT_SUPERVISED')),
  highest_qualification    VARCHAR(120) NOT NULL,
  custom_qualification     VARCHAR(160),
  university_name          VARCHAR(200) NOT NULL,
  qualifying_year          SMALLINT NOT NULL CHECK (qualifying_year BETWEEN 1965 AND 2035),
  degree_mode              VARCHAR(28) NOT NULL DEFAULT 'regular'
                           CHECK (degree_mode IN ('regular', 'distance_or_part_time')),
  experience_years         SMALLINT NOT NULL DEFAULT 0 CHECK (experience_years BETWEEN 0 AND 60),
  license_number           VARCHAR(64),
  state_medical_council    VARCHAR(120),
  license_registered_year  SMALLINT CHECK (license_registered_year IS NULL OR license_registered_year BETWEEN 1965 AND 2035),
  license_valid_until_year SMALLINT CHECK (license_valid_until_year IS NULL OR license_valid_until_year BETWEEN 2024 AND 2050),
  license_expires_on       DATE,
  supervisor_name          VARCHAR(160),
  supervisor_credential    VARCHAR(160),
  association_membership   VARCHAR(160),
  has_indemnity_insurance  BOOLEAN NOT NULL DEFAULT FALSE,
  indemnity_policy_no      VARCHAR(100),
  psv_status               VARCHAR(24) NOT NULL DEFAULT 'pending'
                           CHECK (psv_status IN ('pending', 'matched', 'mismatch', 'manual_override', 'expired')),
  psv_checked_at           TIMESTAMPTZ,
  psv_reference_note       TEXT,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Enforce statutory rules at DB level:
  -- 1. NMC psychiatrists MUST have license_number + state_medical_council + registered year
  -- 2. RCI clinical psychologists MUST have CRR license_number + valid_until_year
  -- 3. Supervised students MUST have supervisor_name + supervisor_credential
  CONSTRAINT chk_statutory_requirements CHECK (
    (statutory_group = 'NMC' AND license_number IS NOT NULL AND state_medical_council IS NOT NULL AND license_registered_year IS NOT NULL)
    OR (statutory_group = 'RCI' AND license_number IS NOT NULL AND license_valid_until_year IS NOT NULL)
    OR (statutory_group = 'STUDENT_SUPERVISED' AND supervisor_name IS NOT NULL AND supervisor_credential IS NOT NULL)
    OR (statutory_group = 'NCAHP_OR_ALLIED')
  )
);

-- Prevent two accounts from claiming the same RCI CRR or State Medical Council license
CREATE UNIQUE INDEX IF NOT EXISTS uq_practitioner_statutory_license
  ON practitioner_credentials (
    statutory_group,
    upper(btrim(license_number)),
    coalesce(upper(btrim(state_medical_council)), '')
  )
  WHERE license_number IS NOT NULL AND btrim(license_number) <> '';

DROP TRIGGER IF EXISTS trg_practitioner_credentials_updated_at ON practitioner_credentials;
CREATE TRIGGER trg_practitioner_credentials_updated_at
  BEFORE UPDATE ON practitioner_credentials
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

-- Separates encrypted private residential KYC address from optional public clinic address
CREATE TABLE IF NOT EXISTS practitioner_addresses (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  practitioner_id  UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE CASCADE,
  address_kind     VARCHAR(20) NOT NULL
                   CHECK (address_kind IN ('residential_kyc', 'practice_clinic')),
  practice_setting VARCHAR(24) NOT NULL
                   CHECK (practice_setting IN ('online_home', 'private_clinic', 'hospital_opd', 'institution_ngo')),
  clinic_name      VARCHAR(160),
  line1_encrypted  TEXT NOT NULL,
  line2_encrypted  TEXT,
  city             VARCHAR(80) NOT NULL,
  state            VARCHAR(64) NOT NULL,
  pincode          CHAR(6) NOT NULL CHECK (pincode ~ '^[1-9][0-9]{5}$'),
  is_public        BOOLEAN NOT NULL DEFAULT FALSE,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (practitioner_id, address_kind),
  -- Residential KYC address can NEVER be marked public
  CONSTRAINT chk_residential_never_public CHECK (
    address_kind <> 'residential_kyc' OR is_public = FALSE
  )
);

DROP TRIGGER IF EXISTS trg_practitioner_addresses_updated_at ON practitioner_addresses;
CREATE TRIGGER trg_practitioner_addresses_updated_at
  BEFORE UPDATE ON practitioner_addresses
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

-- Private local-vault / future India-region KMS-encrypted KYC document metadata
-- (VibeSec: UUID object keys, magic-byte verified by kycDocument.worker.js)
CREATE TABLE IF NOT EXISTS practitioner_documents (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  practitioner_id    UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE CASCADE,
  doc_kind           VARCHAR(24) NOT NULL
                     CHECK (doc_kind IN (
                       'govt_id',
                       'degree',
                       'license',
                       'signature',
                       'clinic_proof',
                       'supporting_doc'
                     )),
  storage_provider   VARCHAR(16) NOT NULL DEFAULT 'local'
                     CHECK (storage_provider IN ('local', 's3', 'gcs')),
  storage_bucket     VARCHAR(80) NOT NULL DEFAULT 'local-kyc-vault',
  storage_object_key VARCHAR(255) NOT NULL UNIQUE,
  original_filename  VARCHAR(180) NOT NULL,
  mime_type          VARCHAR(64) NOT NULL
                     CHECK (mime_type IN ('application/pdf', 'image/jpeg', 'image/png')),
  size_bytes         INT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 5242880),
  sha256_checksum    CHAR(64),
  kms_key_id         VARCHAR(128),
  processing_status  VARCHAR(24) NOT NULL DEFAULT 'queued'
                     CHECK (processing_status IN (
                       'queued',
                       'processing',
                       'stored',
                       'rejected_invalid_file',
                       'failed'
                     )),
  processing_error   VARCHAR(255),
  processed_at       TIMESTAMPTZ,
  review_status      VARCHAR(20) NOT NULL DEFAULT 'pending'
                     CHECK (review_status IN ('pending', 'approved', 'rejected')),
  rejection_note     VARCHAR(255),
  uploaded_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at         TIMESTAMPTZ,
  CONSTRAINT chk_signature_image_and_size CHECK (
    doc_kind <> 'signature'
    OR (mime_type IN ('image/jpeg', 'image/png') AND size_bytes <= 2097152)
  ),
  CONSTRAINT chk_stored_doc_has_checksum CHECK (
    processing_status <> 'stored' OR sha256_checksum IS NOT NULL
  )
);

CREATE INDEX IF NOT EXISTS idx_practitioner_docs_processing
  ON practitioner_documents(processing_status, uploaded_at)
  WHERE deleted_at IS NULL AND processing_status IN ('queued', 'processing');

CREATE UNIQUE INDEX IF NOT EXISTS uq_active_doc_per_kind
  ON practitioner_documents(practitioner_id, doc_kind)
  WHERE deleted_at IS NULL AND processing_status <> 'rejected_invalid_file';

-- Immutable legal attestations (Good Standing, MHCA 2017, Telemedicine, DPDP Act 2023)
CREATE TABLE IF NOT EXISTS practitioner_consents (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  practitioner_id UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE CASCADE,
  consent_type    VARCHAR(48) NOT NULL
                  CHECK (consent_type IN (
                    'good_standing_no_sanctions',
                    'mhca_telemedicine_dpdp_2023'
                  )),
  policy_version  VARCHAR(24) NOT NULL,
  accepted        BOOLEAN NOT NULL CHECK (accepted = TRUE),
  ip_hash         VARCHAR(64),
  user_agent      VARCHAR(255),
  accepted_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_practitioner_consents_owner
  ON practitioner_consents(practitioner_id, consent_type);

-- Clinical Quality Board review & onboarding call log
CREATE TABLE IF NOT EXISTS verification_reviews (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  practitioner_id     UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE CASCADE,
  reviewer_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  decision            VARCHAR(28) NOT NULL
                      CHECK (decision IN (
                        'queued',
                        'in_review',
                        'call_scheduled',
                        'approved',
                        'changes_requested',
                        'rejected',
                        'suspended'
                      )),
  internal_notes      TEXT,
  applicant_feedback  TEXT,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_verification_reviews_practitioner
  ON verification_reviews(practitioner_id, created_at DESC);

-- ============================================================================
-- DOMAIN 5: LIVE "TALK NOW" CASES, TRIAGE, SESSIONS & AUTO-BURN CHAT
-- ============================================================================

CREATE TABLE IF NOT EXISTS support_cases (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  seeker_device_id      UUID REFERENCES seeker_devices(id) ON DELETE SET NULL,
  seeker_account_id     UUID REFERENCES accounts(id) ON DELETE SET NULL,
  owner_responder_id    UUID REFERENCES accounts(id) ON DELETE SET NULL,
  seeker_alias          VARCHAR(32) NOT NULL,
  lang                  VARCHAR(16) NOT NULL DEFAULT 'hi',
  gender_pref           VARCHAR(20)
                        CHECK (gender_pref IS NULL OR gender_pref IN ('any', 'female', 'male', 'nonbinary')),
  risk_level            VARCHAR(16) NOT NULL DEFAULT 'low'
                        CHECK (risk_level IN ('low', 'medium', 'high', 'critical_sos')),
  triage_unsafe_self    VARCHAR(12)
                        CHECK (triage_unsafe_self IS NULL OR triage_unsafe_self IN ('yes', 'no', 'skip')),
  status                VARCHAR(20) NOT NULL DEFAULT 'queued'
                        CHECK (status IN (
                          'queued',
                          'sos_routed',
                          'in_session',
                          'post_help',
                          'owned',
                          'referring',
                          'closed',
                          'stuck'
                        )),
  referral_hop_count    SMALLINT NOT NULL DEFAULT 0
                        CHECK (referral_hop_count BETWEEN 0 AND 3),
  active_session_id     UUID,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_case_has_seeker CHECK (
    seeker_device_id IS NOT NULL OR seeker_account_id IS NOT NULL
  )
);

CREATE INDEX IF NOT EXISTS idx_support_cases_queue
  ON support_cases(status, risk_level, created_at)
  WHERE status IN ('queued', 'in_session', 'stuck');
CREATE INDEX IF NOT EXISTS idx_support_cases_owner
  ON support_cases(owner_responder_id, updated_at DESC)
  WHERE owner_responder_id IS NOT NULL;

DROP TRIGGER IF EXISTS trg_support_cases_updated_at ON support_cases;
CREATE TRIGGER trg_support_cases_updated_at
  BEFORE UPDATE ON support_cases
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

CREATE TABLE IF NOT EXISTS talk_sessions (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id               UUID NOT NULL REFERENCES support_cases(id) ON DELETE CASCADE,
  responder_account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  responder_role        VARCHAR(20) NOT NULL
                        CHECK (responder_role IN ('listener', 'practitioner')),
  session_kind          VARCHAR(24) NOT NULL DEFAULT 'free_talk_now'
                        CHECK (session_kind IN ('free_talk_now', 'followup_paid', 'pro_bono', 'talk_anonymously_paid')),
  channel               VARCHAR(16) NOT NULL DEFAULT 'chat'
                        CHECK (channel IN ('chat', 'audio', 'video')),
  wrap_at_sec           INT NOT NULL DEFAULT 480,
  hard_close_at_sec     INT NOT NULL DEFAULT 600,
  started_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at              TIMESTAMPTZ,
  duration_sec          INT CHECK (duration_sec IS NULL OR duration_sec BETWEEN 0 AND 10800),
  seeker_helped_vote    BOOLEAN,
  supervisor_pinged_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_talk_sessions_case ON talk_sessions(case_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_talk_sessions_responder ON talk_sessions(responder_account_id, started_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS uq_one_open_session_per_case
  ON talk_sessions(case_id)
  WHERE ended_at IS NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'fk_support_cases_active_session'
  ) THEN
    ALTER TABLE support_cases
      ADD CONSTRAINT fk_support_cases_active_session
      FOREIGN KEY (active_session_id) REFERENCES talk_sessions(id) ON DELETE SET NULL;
  END IF;
END $$;

-- AES-256-GCM encrypted messages with 48-hour ephemeral auto-burn
CREATE TABLE IF NOT EXISTS session_messages (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id     UUID NOT NULL REFERENCES talk_sessions(id) ON DELETE CASCADE,
  sender_type    VARCHAR(16) NOT NULL
                 CHECK (sender_type IN ('seeker', 'responder', 'system')),
  ciphertext_b64 TEXT NOT NULL,
  iv_b64         VARCHAR(64) NOT NULL,
  auth_tag_b64   VARCHAR(64) NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at     TIMESTAMPTZ NOT NULL DEFAULT now() + INTERVAL '48 hours'
);

CREATE INDEX IF NOT EXISTS idx_session_messages_timeline
  ON session_messages(session_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_session_messages_burn
  ON session_messages(expires_at);

CREATE TABLE IF NOT EXISTS safety_reports (
  id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id                UUID REFERENCES support_cases(id) ON DELETE SET NULL,
  session_id             UUID REFERENCES talk_sessions(id) ON DELETE SET NULL,
  reported_by_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  report_kind            VARCHAR(24) NOT NULL
                         CHECK (report_kind IN ('spam_abuse', 'crisis_sos', 'boundary_breach')),
  summary                VARCHAR(500) NOT NULL,
  resolved_at            TIMESTAMPTZ,
  resolved_by_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_safety_reports_open
  ON safety_reports(created_at DESC)
  WHERE resolved_at IS NULL;

-- ============================================================================
-- DOMAIN 6: PRIVATE SOAP NOTES & CONSENT-GATED CARE BRIEFS
-- ============================================================================

-- Visible ONLY to author_account_id (strict data-layer IDOR check required)
CREATE TABLE IF NOT EXISTS clinician_case_notes (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id           UUID NOT NULL REFERENCES support_cases(id) ON DELETE CASCADE,
  session_id        UUID REFERENCES talk_sessions(id) ON DELETE SET NULL,
  author_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  note_ciphertext   TEXT NOT NULL,
  iv_b64            VARCHAR(64) NOT NULL,
  auth_tag_b64      VARCHAR(64) NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_clinician_notes_owner
  ON clinician_case_notes(author_account_id, case_id, created_at DESC);

DROP TRIGGER IF EXISTS trg_clinician_notes_updated_at ON clinician_case_notes;
CREATE TRIGGER trg_clinician_notes_updated_at
  BEFORE UPDATE ON clinician_case_notes
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

-- 5-line structured handoff brief: requires 1-tap seeker consent, burns at 7d or 5 reads
CREATE TABLE IF NOT EXISTS care_briefs (
  id                           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id                      UUID NOT NULL REFERENCES support_cases(id) ON DELETE CASCADE,
  created_by_account_id        UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  seeker_consent_granted       BOOLEAN NOT NULL DEFAULT FALSE,
  seeker_consented_at          TIMESTAMPTZ,
  presenting_summary_encrypted TEXT NOT NULL,
  iv_b64                       VARCHAR(64) NOT NULL,
  auth_tag_b64                 VARCHAR(64) NOT NULL,
  risk_level                   VARCHAR(16) NOT NULL
                               CHECK (risk_level IN ('low', 'medium', 'high')),
  phq9_score                   SMALLINT CHECK (phq9_score IS NULL OR phq9_score BETWEEN 0 AND 27),
  gad7_score                   SMALLINT CHECK (gad7_score IS NULL OR gad7_score BETWEEN 0 AND 21),
  lang_pref                    VARCHAR(16),
  gender_pref                  VARCHAR(20),
  read_count                   SMALLINT NOT NULL DEFAULT 0 CHECK (read_count >= 0),
  max_reads                    SMALLINT NOT NULL DEFAULT 5 CHECK (max_reads BETWEEN 1 AND 10),
  expires_at                   TIMESTAMPTZ NOT NULL DEFAULT now() + INTERVAL '7 days',
  burned_at                    TIMESTAMPTZ,
  created_at                   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_care_briefs_case ON care_briefs(case_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_care_briefs_expiry
  ON care_briefs(expires_at)
  WHERE burned_at IS NULL;

-- ============================================================================
-- DOMAIN 7: CARE GRAPH (CIRCLES MAX 10, REFERRALS MAX 3 HOPS) & BOOKINGS
-- ============================================================================

CREATE TABLE IF NOT EXISTS practitioner_circles (
  owner_practitioner_id UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE CASCADE,
  peer_practitioner_id  UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE CASCADE,
  trust_note            VARCHAR(160),
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (owner_practitioner_id, peer_practitioner_id),
  CONSTRAINT chk_no_self_circle CHECK (owner_practitioner_id <> peer_practitioner_id)
);

-- Enforce max 10 peers per practitioner circle atomically
CREATE OR REPLACE FUNCTION enforce_circle_peer_cap()
RETURNS TRIGGER AS $$
DECLARE
  peer_cnt INT;
BEGIN
  SELECT COUNT(*) INTO peer_cnt
  FROM practitioner_circles
  WHERE owner_practitioner_id = NEW.owner_practitioner_id;

  IF peer_cnt >= 10 THEN
    RAISE EXCEPTION 'CIRCLE_CAP_EXCEEDED: A practitioner circle can have at most 10 trusted peers';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_enforce_circle_cap ON practitioner_circles;
CREATE TRIGGER trg_enforce_circle_cap
  BEFORE INSERT ON practitioner_circles
  FOR EACH ROW EXECUTE FUNCTION enforce_circle_peer_cap();

CREATE TABLE IF NOT EXISTS case_referrals (
  id                              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id                         UUID NOT NULL REFERENCES support_cases(id) ON DELETE CASCADE,
  brief_id                        UUID REFERENCES care_briefs(id) ON DELETE SET NULL,
  from_practitioner_id            UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE RESTRICT,
  to_practitioner_id              UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE RESTRICT,
  suggested_third_practitioner_id UUID REFERENCES practitioner_profiles(account_id) ON DELETE SET NULL,
  hop_number                      SMALLINT NOT NULL CHECK (hop_number BETWEEN 1 AND 3),
  masked_preview                  VARCHAR(240) NOT NULL,
  status                          VARCHAR(20) NOT NULL DEFAULT 'pending'
                                  CHECK (status IN (
                                    'pending',
                                    'accepted',
                                    'declined',
                                    'suggested_peer',
                                    'expired',
                                    'cancelled'
                                  )),
  responded_at                    TIMESTAMPTZ,
  expires_at                      TIMESTAMPTZ NOT NULL DEFAULT now() + INTERVAL '24 hours',
  created_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_referral_distinct_peers CHECK (from_practitioner_id <> to_practitioner_id)
);

CREATE INDEX IF NOT EXISTS idx_case_referrals_inbound
  ON case_referrals(to_practitioner_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_case_referrals_case
  ON case_referrals(case_id, created_at DESC);

-- Atomic ownership transfer when target practitioner accepts a referral
CREATE OR REPLACE FUNCTION accept_case_referral_atomic(
  p_referral_id UUID,
  p_acting_practitioner_id UUID
) RETURNS UUID AS $$
DECLARE
  v_case_id UUID;
  v_hop SMALLINT;
BEGIN
  UPDATE case_referrals
  SET status = 'accepted',
      responded_at = now()
  WHERE id = p_referral_id
    AND to_practitioner_id = p_acting_practitioner_id
    AND status = 'pending'
    AND expires_at > now()
  RETURNING case_id, hop_number INTO v_case_id, v_hop;

  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'REFERRAL_NOT_ACCEPTABLE';
  END IF;

  -- Cancel any sibling pending referrals for the same case
  UPDATE case_referrals
  SET status = 'cancelled',
      responded_at = now()
  WHERE case_id = v_case_id
    AND id <> p_referral_id
    AND status = 'pending';

  -- Transfer case ownership & increment hop counter atomically
  UPDATE support_cases
  SET owner_responder_id = p_acting_practitioner_id,
      referral_hop_count = v_hop,
      status = 'owned'
  WHERE id = v_case_id
    AND referral_hop_count < 3;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'MAX_REFERRAL_HOPS_REACHED';
  END IF;

  RETURN v_case_id;
END;
$$ LANGUAGE plpgsql;

CREATE TABLE IF NOT EXISTS practitioner_availability_slots (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  practitioner_id   UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE CASCADE,
  day_of_week       SMALLINT CHECK (day_of_week IS NULL OR day_of_week BETWEEN 0 AND 6),
  specific_date     DATE,
  start_time_ist    TIME NOT NULL,
  end_time_ist      TIME NOT NULL,
  slot_duration_min SMALLINT NOT NULL DEFAULT 45 CHECK (slot_duration_min IN (15, 30, 45, 60)),
  modality          VARCHAR(24) NOT NULL
                    CHECK (modality IN (
                      'online', 'offline', 'at_home', 'any',
                      'online_chat_audio', 'online_video', 'in_person', 'hybrid'
                    )),
  is_blocked        BOOLEAN NOT NULL DEFAULT FALSE,
  timezone          VARCHAR(64) NOT NULL DEFAULT 'Asia/Kolkata',
  is_active         BOOLEAN NOT NULL DEFAULT TRUE,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_slot_day_or_date CHECK (
    (day_of_week IS NOT NULL AND specific_date IS NULL)
    OR (day_of_week IS NULL AND specific_date IS NOT NULL)
  ),
  CONSTRAINT chk_slot_time_order CHECK (end_time_ist > start_time_ist)
);

CREATE INDEX IF NOT EXISTS idx_availability_practitioner
  ON practitioner_availability_slots(practitioner_id, is_active);

DROP TRIGGER IF EXISTS trg_availability_slots_updated_at ON practitioner_availability_slots;
CREATE TRIGGER trg_availability_slots_updated_at
  BEFORE UPDATE ON practitioner_availability_slots
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

CREATE TABLE IF NOT EXISTS consultation_bookings (
  id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id                 UUID REFERENCES support_cases(id) ON DELETE SET NULL,
  seeker_account_id       UUID REFERENCES accounts(id) ON DELETE SET NULL,
  seeker_device_id        UUID REFERENCES seeker_devices(id) ON DELETE SET NULL,
  practitioner_id         UUID NOT NULL REFERENCES practitioner_profiles(account_id) ON DELETE RESTRICT,
  scheduled_start_at      TIMESTAMPTZ NOT NULL,
  scheduled_end_at        TIMESTAMPTZ NOT NULL,
  modality                VARCHAR(24) NOT NULL
                          CHECK (modality IN ('online', 'offline', 'at_home', 'online_chat_audio', 'online_video', 'in_person')),
  service_mode            VARCHAR(20) NOT NULL DEFAULT 'online'
                          CHECK (service_mode IN ('online', 'offline', 'at_home')),
  practitioner_tier       VARCHAR(24) NOT NULL DEFAULT 'psychologist'
                          CHECK (practitioner_tier IN ('psychologist', 'psychologist_gold')),
  base_fee_inr            INT NOT NULL DEFAULT 0 CHECK (base_fee_inr BETWEEN 0 AND 30000),
  service_premium_inr     INT NOT NULL DEFAULT 0 CHECK (service_premium_inr BETWEEN 0 AND 15000),
  fee_inr                 INT NOT NULL DEFAULT 0 CHECK (fee_inr BETWEEN 0 AND 45000),
  payment_mode            VARCHAR(28) NOT NULL DEFAULT 'gateway_escrow'
                          CHECK (payment_mode IN ('pro_bono', 'direct_upi_zero_comm', 'gateway_escrow')),
  payment_status          VARCHAR(24) NOT NULL DEFAULT 'pending'
                          CHECK (payment_status IN ('not_required', 'pending', 'paid', 'failed', 'refunded')),
  payment_order_id        UUID,
  payment_reference       VARCHAR(100),
  video_room_id           VARCHAR(64) UNIQUE,
  video_join_token_sha256 CHAR(64),
  video_call_url          VARCHAR(255),
  video_link_sent_at      TIMESTAMPTZ,
  home_address_encrypted  TEXT,
  home_city               VARCHAR(80),
  home_pincode            CHAR(6) CHECK (home_pincode IS NULL OR home_pincode ~ '^[1-9][0-9]{5}$'),
  client_notes            VARCHAR(500),
  expires_at              TIMESTAMPTZ,
  confirmed_at            TIMESTAMPTZ,
  started_at              TIMESTAMPTZ,
  completed_at            TIMESTAMPTZ,
  cancelled_at            TIMESTAMPTZ,
  cancelled_by_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  cancellation_reason     VARCHAR(500),
  expired_at              TIMESTAMPTZ,
  no_show_at              TIMESTAMPTZ,
  reminder_sent_at        TIMESTAMPTZ,
  version                 INT NOT NULL DEFAULT 1 CHECK (version >= 1),
  status                  VARCHAR(28) NOT NULL DEFAULT 'pending_payment'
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
                          )),
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_booking_window CHECK (scheduled_end_at > scheduled_start_at)
);

CREATE INDEX IF NOT EXISTS idx_bookings_seeker
  ON consultation_bookings(seeker_account_id, created_at DESC)
  WHERE seeker_account_id IS NOT NULL;

DROP TRIGGER IF EXISTS trg_bookings_updated_at ON consultation_bookings;
CREATE TRIGGER trg_bookings_updated_at
  BEFORE UPDATE ON consultation_bookings
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

CREATE TABLE IF NOT EXISTS booking_status_history (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  booking_id      UUID NOT NULL REFERENCES consultation_bookings(id) ON DELETE CASCADE,
  from_status     VARCHAR(28)
                  CHECK (from_status IS NULL OR from_status IN (
                    'pending_payment', 'requested', 'confirmed', 'in_progress',
                    'completed', 'cancelled_by_seeker', 'cancelled_by_practitioner',
                    'no_show', 'expired'
                  )),
  to_status       VARCHAR(28) NOT NULL
                  CHECK (to_status IN (
                    'pending_payment', 'requested', 'confirmed', 'in_progress',
                    'completed', 'cancelled_by_seeker', 'cancelled_by_practitioner',
                    'no_show', 'expired'
                  )),
  changed_by_id   UUID REFERENCES accounts(id) ON DELETE SET NULL,
  changed_by_role VARCHAR(24) NOT NULL DEFAULT 'system'
                  CHECK (changed_by_role IN (
                    'seeker', 'practitioner', 'clinical_reviewer', 'super_admin', 'system', 'worker'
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

-- ============================================================================
-- DOMAIN 7B: PROVIDER-AGNOSTIC VIDEO SESSIONS & LIFECYCLE EVENTS
-- ============================================================================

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
                           'created', 'ready', 'active', 'ended', 'expired', 'cancelled', 'failed'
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

CREATE TABLE IF NOT EXISTS video_session_events (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  video_session_id UUID NOT NULL REFERENCES video_sessions(id) ON DELETE CASCADE,
  booking_id       UUID NOT NULL REFERENCES consultation_bookings(id) ON DELETE CASCADE,
  event_type       VARCHAR(48) NOT NULL
                   CHECK (event_type IN (
                     'session_created', 'provider_room_provisioned', 'provider_error',
                     'participant_authorized', 'participant_joined', 'participant_left',
                     'session_started', 'session_ended', 'session_expired',
                     'session_cancelled', 'session_cleaned_up', 'provider_room_closed',
                     'token_issued'
                   )),
  actor_account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
  actor_role       VARCHAR(24) NOT NULL DEFAULT 'system'
                   CHECK (actor_role IN (
                     'seeker', 'practitioner', 'clinical_reviewer', 'super_admin', 'system', 'worker'
                   )),
  idempotency_key  VARCHAR(128) UNIQUE,
  payload          JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_video_session_events_session
  ON video_session_events(video_session_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_video_session_events_booking
  ON video_session_events(booking_id, created_at ASC);

-- ============================================================================
-- DOMAIN 8: PAYMENT GATEWAY ORDERS (SESSION BOOKINGS & TALK ANONYMOUSLY)
-- ============================================================================

CREATE TABLE IF NOT EXISTS payment_orders (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  purpose             VARCHAR(32) NOT NULL
                      CHECK (purpose IN ('session_booking', 'talk_anonymously')),
  booking_id          UUID REFERENCES consultation_bookings(id) ON DELETE SET NULL,
  support_case_id     UUID REFERENCES support_cases(id) ON DELETE SET NULL,
  seeker_account_id   UUID REFERENCES accounts(id) ON DELETE SET NULL,
  seeker_device_id    UUID REFERENCES seeker_devices(id) ON DELETE SET NULL,
  plan_code           VARCHAR(48),
  provider            VARCHAR(24) NOT NULL DEFAULT 'placeholder'
                      CHECK (provider IN ('placeholder', 'razorpay', 'stripe')),
  provider_mode       VARCHAR(16) NOT NULL DEFAULT 'placeholder'
                      CHECK (provider_mode IN ('placeholder', 'live')),
  provider_order_id   VARCHAR(100) NOT NULL UNIQUE,
  provider_payment_id VARCHAR(100) UNIQUE,
  amount_inr          INT NOT NULL CHECK (amount_inr BETWEEN 0 AND 100000),
  amount_paise        INT NOT NULL CHECK (amount_paise BETWEEN 0 AND 10000000),
  currency            CHAR(3) NOT NULL DEFAULT 'INR',
  status              VARCHAR(24) NOT NULL DEFAULT 'created'
                      CHECK (status IN ('created', 'authorized', 'captured', 'failed', 'refunded', 'expired')),
  payment_method      VARCHAR(32),
  signature_verified  BOOLEAN NOT NULL DEFAULT FALSE,
  metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
  paid_at             TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_payment_orders_seeker
  ON payment_orders(seeker_account_id, created_at DESC)
  WHERE seeker_account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_payment_orders_booking
  ON payment_orders(booking_id)
  WHERE booking_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_payment_orders_purpose_status
  ON payment_orders(purpose, status, created_at DESC);

DROP TRIGGER IF EXISTS trg_payment_orders_updated_at ON payment_orders;
CREATE TRIGGER trg_payment_orders_updated_at
  BEFORE UPDATE ON payment_orders
  FOR EACH ROW EXECUTE FUNCTION set_row_updated_at();

-- Idempotent forward-migration upgrades for existing databases
DO $$
BEGIN
  -- practitioner_profiles tier, service modes & consultation_mode constraint upgrade
  ALTER TABLE practitioner_profiles
    ADD COLUMN IF NOT EXISTS practitioner_tier VARCHAR(24) NOT NULL DEFAULT 'psychologist';
  ALTER TABLE practitioner_profiles
    ADD COLUMN IF NOT EXISTS service_modes TEXT[] NOT NULL DEFAULT ARRAY['online'];
  ALTER TABLE practitioner_profiles
    ADD COLUMN IF NOT EXISTS at_home_surcharge_inr INT NOT NULL DEFAULT 1000;

  ALTER TABLE practitioner_profiles DROP CONSTRAINT IF EXISTS practitioner_profiles_consultation_mode_check;
  ALTER TABLE practitioner_profiles
    ADD CONSTRAINT practitioner_profiles_consultation_mode_check
    CHECK (consultation_mode IN ('online_chat_audio', 'online_video', 'in_person', 'hybrid', 'online', 'offline', 'at_home'));

  ALTER TABLE practitioner_profiles DROP CONSTRAINT IF EXISTS practitioner_profiles_practitioner_tier_check;
  ALTER TABLE practitioner_profiles
    ADD CONSTRAINT practitioner_profiles_practitioner_tier_check
    CHECK (practitioner_tier IN ('psychologist', 'psychologist_gold'));

  ALTER TABLE practitioner_profiles DROP CONSTRAINT IF EXISTS practitioner_profiles_at_home_surcharge_inr_check;
  ALTER TABLE practitioner_profiles
    ADD CONSTRAINT practitioner_profiles_at_home_surcharge_inr_check
    CHECK (at_home_surcharge_inr BETWEEN 0 AND 15000);

  -- consultation_bookings service modes, tiers, internal video call & payment links
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS service_mode VARCHAR(20) NOT NULL DEFAULT 'online';
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS practitioner_tier VARCHAR(24) NOT NULL DEFAULT 'psychologist';
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS base_fee_inr INT NOT NULL DEFAULT 0;
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS service_premium_inr INT NOT NULL DEFAULT 0;
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS payment_status VARCHAR(24) NOT NULL DEFAULT 'pending';
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS payment_order_id UUID;
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS video_room_id VARCHAR(64);
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS video_join_token_sha256 CHAR(64);
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS video_call_url VARCHAR(255);
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS video_link_sent_at TIMESTAMPTZ;
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS home_address_encrypted TEXT;
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS home_city VARCHAR(80);
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS home_pincode CHAR(6);
  ALTER TABLE consultation_bookings
    ADD COLUMN IF NOT EXISTS client_notes VARCHAR(500);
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

  -- practitioner_availability_slots upgrades for client service modes & date blackouts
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
      'online', 'offline', 'at_home', 'any',
      'online_chat_audio', 'online_video', 'in_person', 'hybrid'
    ));

  -- support_cases payment link for paid Talk Anonymously passes
  ALTER TABLE support_cases
    ADD COLUMN IF NOT EXISTS payment_order_id UUID;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'fk_consultation_bookings_payment_order'
  ) THEN
    ALTER TABLE consultation_bookings
      ADD CONSTRAINT fk_consultation_bookings_payment_order
      FOREIGN KEY (payment_order_id) REFERENCES payment_orders(id) ON DELETE SET NULL;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'fk_consultation_bookings_cancelled_by'
  ) THEN
    ALTER TABLE consultation_bookings
      ADD CONSTRAINT fk_consultation_bookings_cancelled_by
      FOREIGN KEY (cancelled_by_account_id) REFERENCES accounts(id) ON DELETE SET NULL;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'fk_support_cases_payment_order'
  ) THEN
    ALTER TABLE support_cases
      ADD CONSTRAINT fk_support_cases_payment_order
      FOREIGN KEY (payment_order_id) REFERENCES payment_orders(id) ON DELETE SET NULL;
  END IF;

  -- Ensure existing consultation_bookings check constraints allow pending_payment, in_progress, expired & client service modes
  ALTER TABLE consultation_bookings DROP CONSTRAINT IF EXISTS consultation_bookings_status_check;
  ALTER TABLE consultation_bookings
    ADD CONSTRAINT consultation_bookings_status_check
    CHECK (status IN (
      'pending_payment', 'requested', 'confirmed', 'in_progress', 'completed',
      'cancelled_by_seeker', 'cancelled_by_practitioner', 'no_show', 'expired'
    ));

  ALTER TABLE consultation_bookings DROP CONSTRAINT IF EXISTS consultation_bookings_version_check;
  ALTER TABLE consultation_bookings
    ADD CONSTRAINT consultation_bookings_version_check
    CHECK (version >= 1);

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

  ALTER TABLE consultation_bookings DROP CONSTRAINT IF EXISTS consultation_bookings_modality_check;
  ALTER TABLE consultation_bookings
    ADD CONSTRAINT consultation_bookings_modality_check
    CHECK (modality IN ('online', 'offline', 'at_home', 'online_chat_audio', 'online_video', 'in_person'));

  ALTER TABLE consultation_bookings DROP CONSTRAINT IF EXISTS consultation_bookings_fee_inr_check;
  ALTER TABLE consultation_bookings
    ADD CONSTRAINT consultation_bookings_fee_inr_check
    CHECK (fee_inr BETWEEN 0 AND 45000);

  -- Ensure talk_sessions session_kind allows talk_anonymously_paid
  ALTER TABLE talk_sessions ALTER COLUMN session_kind TYPE VARCHAR(24);
  ALTER TABLE talk_sessions DROP CONSTRAINT IF EXISTS talk_sessions_session_kind_check;
  ALTER TABLE talk_sessions
    ADD CONSTRAINT talk_sessions_session_kind_check
    CHECK (session_kind IN ('free_talk_now', 'followup_paid', 'pro_bono', 'talk_anonymously_paid'));

  -- Ensure otp_verifications purpose allows password_reset
  ALTER TABLE otp_verifications DROP CONSTRAINT IF EXISTS otp_verifications_purpose_check;
  ALTER TABLE otp_verifications
    ADD CONSTRAINT otp_verifications_purpose_check
    CHECK (purpose IN ('register_email', 'register_phone', 'login', 'password_reset'));

  -- seeker_profiles OAuth profile picture (bucket-backed storage metadata)
  ALTER TABLE seeker_profiles
    ADD COLUMN IF NOT EXISTS avatar_storage_provider VARCHAR(16);
  ALTER TABLE seeker_profiles
    ADD COLUMN IF NOT EXISTS avatar_storage_bucket VARCHAR(80);
  ALTER TABLE seeker_profiles
    ADD COLUMN IF NOT EXISTS avatar_object_key VARCHAR(255);
  ALTER TABLE seeker_profiles
    ADD COLUMN IF NOT EXISTS avatar_mime_type VARCHAR(64);
  ALTER TABLE seeker_profiles
    ADD COLUMN IF NOT EXISTS avatar_size_bytes INT;
  ALTER TABLE seeker_profiles
    ADD COLUMN IF NOT EXISTS avatar_sha256 CHAR(64);
  ALTER TABLE seeker_profiles
    ADD COLUMN IF NOT EXISTS avatar_source_url VARCHAR(1024);
  ALTER TABLE seeker_profiles
    ADD COLUMN IF NOT EXISTS avatar_updated_at TIMESTAMPTZ;

  ALTER TABLE seeker_profiles DROP CONSTRAINT IF EXISTS seeker_profiles_avatar_storage_provider_check;
  ALTER TABLE seeker_profiles
    ADD CONSTRAINT seeker_profiles_avatar_storage_provider_check
    CHECK (avatar_storage_provider IS NULL OR avatar_storage_provider IN ('local', 's3', 'gcs'));

  ALTER TABLE seeker_profiles DROP CONSTRAINT IF EXISTS seeker_profiles_avatar_mime_type_check;
  ALTER TABLE seeker_profiles
    ADD CONSTRAINT seeker_profiles_avatar_mime_type_check
    CHECK (avatar_mime_type IS NULL OR avatar_mime_type IN ('image/jpeg', 'image/png', 'image/webp'));

  ALTER TABLE seeker_profiles DROP CONSTRAINT IF EXISTS seeker_profiles_avatar_size_bytes_check;
  ALTER TABLE seeker_profiles
    ADD CONSTRAINT seeker_profiles_avatar_size_bytes_check
    CHECK (avatar_size_bytes IS NULL OR (avatar_size_bytes > 0 AND avatar_size_bytes <= 2097152));
END $$;

-- Indexes that depend on forward-migrated columns must run AFTER the DO $$ block
CREATE INDEX IF NOT EXISTS idx_bookings_practitioner_time
  ON consultation_bookings(practitioner_id, scheduled_start_at)
  WHERE status IN ('pending_payment', 'requested', 'confirmed', 'in_progress');
CREATE INDEX IF NOT EXISTS idx_bookings_video_room
  ON consultation_bookings(video_room_id)
  WHERE video_room_id IS NOT NULL;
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
CREATE INDEX IF NOT EXISTS idx_availability_practitioner_day
  ON practitioner_availability_slots(practitioner_id, day_of_week)
  WHERE is_active = TRUE AND day_of_week IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_availability_practitioner_date
  ON practitioner_availability_slots(practitioner_id, specific_date)
  WHERE is_active = TRUE AND specific_date IS NOT NULL;

-- Targeted indexes for Seeker history, Talk Now device lookups, KYC listings, live responder counts & retention purge
CREATE INDEX IF NOT EXISTS idx_support_cases_seeker_account
  ON support_cases(seeker_account_id, created_at DESC)
  WHERE seeker_account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_support_cases_seeker_device
  ON support_cases(seeker_device_id, created_at DESC)
  WHERE seeker_device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_practitioner_docs_owner_active
  ON practitioner_documents(practitioner_id, uploaded_at DESC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_listener_profiles_available
  ON listener_profiles(updated_at DESC)
  WHERE is_approved = TRUE AND availability_mode = 'available';
CREATE INDEX IF NOT EXISTS idx_practitioner_profiles_available_live
  ON practitioner_profiles(updated_at DESC)
  WHERE verification_stage = 'verified' AND availability_mode = 'available';
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_cleanup
  ON auth_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_otp_verifications_expires_cleanup
  ON otp_verifications(expires_at);

COMMIT;
