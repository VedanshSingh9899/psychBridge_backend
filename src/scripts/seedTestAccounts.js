// backend/src/scripts/seedTestAccounts.js
// Idempotent manual seeder (`npm run seed:test-accounts`) for dedicated QA test accounts
// across EVERY role and admin power level:
//   - User / Seeker (primary + secondary for anti-IDOR / concurrency)
//       test.user@psycbridge.com
//       test.user2@psycbridge.com
//   - Professional / Practitioner (Gold all-modes + Standard online-only)
//       test.pro@psycbridge.com
//       test.pro2@psycbridge.com
//   - Admin (ALL 3 power levels)
//       test.admin.super@psycbridge.com  -> super_admin       (max / all powers)
//       test.admin.mid@psycbridge.com    -> clinical_reviewer (mid power)
//       test.admin.ops@psycbridge.com    -> coordinator       (ops / queue power)
//
// NEVER runs automatically on server startup. NEVER hardcodes a password in git.
// Usage:
//   npm run seed:test-accounts -- --password "YourChosenQaPassword#2026"
//   npm run seed:test-accounts -- --password "YourChosenQaPassword#2026" --sql-only

import bcrypt from 'bcryptjs';
import env from '../config/env.js';
import { getPool, shutdownPostgres } from '../core/pgManager.js';
import { sealField } from '../utils/crypto.js';
import logger from '../utils/logger.js';

export const QA_TEST_ACCOUNTS = Object.freeze({
  seekers: Object.freeze([
    {
      key: 'seekerA',
      email: 'test.user@psycbridge.com',
      phone: '+919900010001',
      displayAlias: 'QATestUser',
      preferredLanguages: ['en', 'hi'],
    },
    {
      key: 'seekerB',
      email: 'test.user2@psycbridge.com',
      phone: '+919900010002',
      displayAlias: 'QATestUserTwo',
      preferredLanguages: ['en', 'hi'],
    },
  ]),
  practitioners: Object.freeze([
    {
      key: 'practitionerA',
      email: 'test.pro@psycbridge.com',
      phone: '+919900020001',
      applicationCode: 'PB-APP-QA-0001',
      provisionalCode: 'PB-PROV-990001',
      fullName: 'Dr. QA Gold Practitioner',
      publicAlias: 'Dr. QA Gold Practitioner (Clinical Psychologist)',
      dob: '1986-05-14',
      gender: 'Female',
      state: 'Karnataka',
      city: 'Bengaluru',
      category: 'Clinical Psychologist',
      qualification: 'M.Phil Clinical Psychology (RCI)',
      university: 'NIMHANS Bengaluru',
      qualifyingYear: 2014,
      experienceYears: 10,
      statutoryGroup: 'RCI',
      licenseNumber: 'A99001-QA',
      licenseValidUntil: 2032,
      tier: 'psychologist_gold',
      consultationMode: 'hybrid',
      serviceModes: ['online', 'offline', 'hybrid', 'at_home'],
      sessionFeeInr: 1500,
      atHomeSurchargeInr: 1000,
      languages: ['English', 'Hindi'],
      focusAreas: ['Anxiety & Panic', 'Stress & Burnout'],
      approaches: ['CBT', 'ACT'],
      clinicName: 'QA Indiranagar Wellness Clinic',
      clinicLine1: '100 Feet Road, Indiranagar, Bengaluru',
      clinicPincode: '560038',
      shortBio: 'Dedicated QA verified Gold / Premium clinical psychologist test account.',
    },
    {
      key: 'practitionerB',
      email: 'test.pro2@psycbridge.com',
      phone: '+919900020002',
      applicationCode: 'PB-APP-QA-0002',
      provisionalCode: 'PB-PROV-990002',
      fullName: 'Dr. QA Standard Practitioner',
      publicAlias: 'Dr. QA Standard Practitioner (Counselling Psychologist)',
      dob: '1992-08-20',
      gender: 'Male',
      state: 'Maharashtra',
      city: 'Mumbai',
      category: 'Counselling Psychologist',
      qualification: 'M.A. / M.Sc. Clinical or Counselling Psychology',
      university: 'TISS Mumbai',
      qualifyingYear: 2020,
      experienceYears: 4,
      statutoryGroup: 'NCAHP_OR_ALLIED',
      licenseNumber: null,
      licenseValidUntil: null,
      tier: 'psychologist',
      consultationMode: 'online',
      serviceModes: ['online'],
      sessionFeeInr: 900,
      atHomeSurchargeInr: 1000,
      languages: ['English', 'Hindi'],
      focusAreas: ['Academic & Exam Stress', 'Sleep & Insomnia'],
      approaches: ['CBT', 'Person-Centered'],
      clinicName: null,
      clinicLine1: 'Pali Hill Road, Bandra West, Mumbai',
      clinicPincode: '400050',
      shortBio: 'Dedicated QA verified standard online counselling psychologist test account.',
    },
  ]),
  admins: Object.freeze([
    {
      key: 'adminSuper',
      email: 'test.admin.super@psycbridge.com',
      role: 'super_admin',
      powerLevel: 'max',
      description: 'Super Admin — Max / All Powers (registrations, documents, decisions, suspend, tier, queue, audit logs)',
    },
    {
      key: 'adminMid',
      email: 'test.admin.mid@psycbridge.com',
      role: 'clinical_reviewer',
      powerLevel: 'mid',
      description: 'Clinical Reviewer — Mid Power (registrations, documents, clinical decisions, notify, queue; blocked from tier, suspend, audit logs)',
    },
    {
      key: 'adminOps',
      email: 'test.admin.ops@psycbridge.com',
      role: 'coordinator',
      powerLevel: 'ops',
      description: 'Coordinator — Ops Power (login, /me, live queue only; blocked from registrations, documents, decisions, tier, audit logs)',
    },
  ]),
});

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const eqIdx = token.indexOf('=');
    if (eqIdx !== -1) {
      out[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
    } else if (argv[i + 1] && !argv[i + 1].startsWith('--')) {
      out[token.slice(2)] = argv[++i];
    } else {
      out[token.slice(2)] = 'true';
    }
  }
  return out;
}

function resolvePasswords(args, envVars = process.env) {
  const shared = String(args.password || envVars.QA_TEST_PASSWORD || '');
  const map = {
    seekerA: String(args['user-password'] || envVars.QA_SEEKER_A_PASSWORD || shared),
    seekerB: String(args['user2-password'] || envVars.QA_SEEKER_B_PASSWORD || shared),
    practitionerA: String(args['pro-password'] || envVars.QA_PRAC_A_PASSWORD || shared),
    practitionerB: String(args['pro2-password'] || envVars.QA_PRAC_B_PASSWORD || shared),
    adminSuper: String(args['admin-super-password'] || envVars.QA_ADMIN_SUPER_PASSWORD || envVars.QA_ADMIN_PASSWORD || shared),
    adminMid: String(args['admin-mid-password'] || envVars.QA_ADMIN_MID_PASSWORD || shared),
    adminOps: String(args['admin-ops-password'] || envVars.QA_ADMIN_OPS_PASSWORD || shared),
  };

  for (const [k, pw] of Object.entries(map)) {
    if (pw.length < 12) {
      throw new Error(
        `Password for "${k}" must be at least 12 characters. Pass --password "<YourStrongPassword#2026>" or set QA_TEST_PASSWORD.`,
      );
    }
  }
  return map;
}

function sqlLiteral(val) {
  if (val === null || val === undefined) return 'NULL';
  if (typeof val === 'number') return String(val);
  if (typeof val === 'boolean') return val ? 'TRUE' : 'FALSE';
  if (Array.isArray(val)) {
    return `ARRAY[${val.map((v) => sqlLiteral(v)).join(', ')}]::text[]`;
  }
  return `'${String(val).replace(/'/g, "''")}'`;
}

function buildSqlScript(hashes, config = env) {
  const lines = [
    '-- ============================================================================',
    '-- psycBridge — Idempotent QA Test Accounts Seed (Manual psql Execution)',
    '-- ============================================================================',
    '-- Safe to re-run anytime. Seeds:',
    '--   Seekers : test.user@psycbridge.com, test.user2@psycbridge.com',
    '--   Pros    : test.pro@psycbridge.com (Gold), test.pro2@psycbridge.com (Standard)',
    '--   Admins  : test.admin.super@psycbridge.com (super_admin / max)',
    '--             test.admin.mid@psycbridge.com   (clinical_reviewer / mid)',
    '--             test.admin.ops@psycbridge.com   (coordinator / ops)',
    '-- ============================================================================',
    '',
    'BEGIN;',
    '',
  ];

  // Seekers
  for (const s of QA_TEST_ACCOUNTS.seekers) {
    lines.push(`-- Seeker: ${s.email}`);
    lines.push(`WITH acc AS (`);
    lines.push(`  INSERT INTO accounts (primary_role, email, phone_e164, password_hash, auth_provider, email_verified_at, phone_verified_at, status)`);
    lines.push(`  VALUES ('seeker', ${sqlLiteral(s.email)}, ${sqlLiteral(s.phone)}, ${sqlLiteral(hashes[s.key])}, 'password', now(), now(), 'active')`);
    lines.push(`  ON CONFLICT (email) DO UPDATE SET`);
    lines.push(`    primary_role = 'seeker',`);
    lines.push(`    password_hash = EXCLUDED.password_hash,`);
    lines.push(`    auth_provider = 'password',`);
    lines.push(`    email_verified_at = COALESCE(accounts.email_verified_at, now()),`);
    lines.push(`    phone_verified_at = COALESCE(accounts.phone_verified_at, now()),`);
    lines.push(`    status = 'active'`);
    lines.push(`  RETURNING id`);
    lines.push(`)`);
    lines.push(`INSERT INTO seeker_profiles (account_id, display_alias, preferred_languages)`);
    lines.push(`SELECT id, ${sqlLiteral(s.displayAlias)}, ${sqlLiteral(s.preferredLanguages)} FROM acc`);
    lines.push(`ON CONFLICT (account_id) DO UPDATE SET display_alias = EXCLUDED.display_alias;`);
    lines.push('');
  }

  // Practitioners
  const hasRealPiiKey = Boolean(String(config.PII_ENCRYPTION_KEY || '').trim());
  for (const p of QA_TEST_ACCOUNTS.practitioners) {
    lines.push(`-- Practitioner (${p.tier}): ${p.email}`);
    lines.push(`WITH acc AS (`);
    lines.push(`  INSERT INTO accounts (primary_role, email, phone_e164, password_hash, auth_provider, email_verified_at, phone_verified_at, status)`);
    lines.push(`  VALUES ('practitioner', ${sqlLiteral(p.email)}, ${sqlLiteral(p.phone)}, ${sqlLiteral(hashes[p.key])}, 'password', now(), now(), 'active')`);
    lines.push(`  ON CONFLICT (email) DO UPDATE SET`);
    lines.push(`    primary_role = 'practitioner',`);
    lines.push(`    password_hash = EXCLUDED.password_hash,`);
    lines.push(`    auth_provider = 'password',`);
    lines.push(`    email_verified_at = COALESCE(accounts.email_verified_at, now()),`);
    lines.push(`    phone_verified_at = COALESCE(accounts.phone_verified_at, now()),`);
    lines.push(`    status = 'active'`);
    lines.push(`  RETURNING id`);
    lines.push(`), prof AS (`);
    lines.push(`  INSERT INTO practitioner_profiles (`);
    lines.push(`    account_id, application_code, provisional_code, full_legal_name, public_alias,`);
    lines.push(`    dob, gender, base_state, base_city, is_student_intern, category,`);
    lines.push(`    languages, focus_areas, therapeutic_approaches, consultation_mode,`);
    lines.push(`    practitioner_tier, service_modes, at_home_surcharge_inr, session_fee_inr,`);
    lines.push(`    opt_in_talk_now, short_bio, verification_stage, is_publicly_listed,`);
    lines.push(`    availability_mode, submitted_at, verified_at`);
    lines.push(`  )`);
    lines.push(`  SELECT id, ${sqlLiteral(p.applicationCode)}, ${sqlLiteral(p.provisionalCode)}, ${sqlLiteral(p.fullName)}, ${sqlLiteral(p.publicAlias)},`);
    lines.push(`         ${sqlLiteral(p.dob)}::date, ${sqlLiteral(p.gender)}, ${sqlLiteral(p.state)}, ${sqlLiteral(p.city)}, FALSE, ${sqlLiteral(p.category)},`);
    lines.push(`         ${sqlLiteral(p.languages)}, ${sqlLiteral(p.focusAreas)}, ${sqlLiteral(p.approaches)}, ${sqlLiteral(p.consultationMode)},`);
    lines.push(`         ${sqlLiteral(p.tier)}, ${sqlLiteral(p.serviceModes)}, ${sqlLiteral(p.atHomeSurchargeInr)}, ${sqlLiteral(p.sessionFeeInr)},`);
    lines.push(`         TRUE, ${sqlLiteral(p.shortBio)}, 'verified', TRUE, 'scheduled_only', now(), now()`);
    lines.push(`  FROM acc`);
    lines.push(`  ON CONFLICT (account_id) DO UPDATE SET`);
    lines.push(`    practitioner_tier = EXCLUDED.practitioner_tier,`);
    lines.push(`    consultation_mode = EXCLUDED.consultation_mode,`);
    lines.push(`    service_modes = EXCLUDED.service_modes,`);
    lines.push(`    at_home_surcharge_inr = EXCLUDED.at_home_surcharge_inr,`);
    lines.push(`    session_fee_inr = EXCLUDED.session_fee_inr,`);
    lines.push(`    verification_stage = 'verified',`);
    lines.push(`    is_publicly_listed = TRUE`);
    lines.push(`  RETURNING account_id`);
    lines.push(`)`);
    lines.push(`INSERT INTO practitioner_credentials (`);
    lines.push(`  practitioner_id, statutory_group, highest_qualification, university_name,`);
    lines.push(`  qualifying_year, degree_mode, experience_years, license_number,`);
    lines.push(`  license_valid_until_year, psv_status, psv_checked_at`);
    lines.push(`)`);
    lines.push(`SELECT account_id, ${sqlLiteral(p.statutoryGroup)}, ${sqlLiteral(p.qualification)}, ${sqlLiteral(p.university)},`);
    lines.push(`       ${sqlLiteral(p.qualifyingYear)}, 'regular', ${sqlLiteral(p.experienceYears)}, ${sqlLiteral(p.licenseNumber)},`);
    lines.push(`       ${sqlLiteral(p.licenseValidUntil)}, 'matched', now()`);
    lines.push(`FROM prof`);
    lines.push(`ON CONFLICT (practitioner_id) DO UPDATE SET`);
    lines.push(`  experience_years = EXCLUDED.experience_years,`);
    lines.push(`  psv_status = 'matched';`);

    if (hasRealPiiKey) {
      const sealedLine1 = sealField(p.clinicLine1, config);
      lines.push(`INSERT INTO practitioner_addresses (`);
      lines.push(`  practitioner_id, address_kind, practice_setting, clinic_name,`);
      lines.push(`  line1_encrypted, city, state, pincode, is_public`);
      lines.push(`)`);
      lines.push(`SELECT id, 'residential_kyc', ${sqlLiteral(p.clinicName ? 'private_clinic' : 'online_home')}, ${sqlLiteral(p.clinicName)},`);
      lines.push(`       ${sqlLiteral(sealedLine1)}, ${sqlLiteral(p.city)}, ${sqlLiteral(p.state)}, ${sqlLiteral(p.clinicPincode)}, FALSE`);
      lines.push(`FROM accounts WHERE email = ${sqlLiteral(p.email)}`);
      lines.push(`ON CONFLICT (practitioner_id, address_kind) DO NOTHING;`);
      if (p.clinicName) {
        lines.push(`INSERT INTO practitioner_addresses (`);
        lines.push(`  practitioner_id, address_kind, practice_setting, clinic_name,`);
        lines.push(`  line1_encrypted, city, state, pincode, is_public`);
        lines.push(`)`);
        lines.push(`SELECT id, 'practice_clinic', 'private_clinic', ${sqlLiteral(p.clinicName)},`);
        lines.push(`       ${sqlLiteral(sealedLine1)}, ${sqlLiteral(p.city)}, ${sqlLiteral(p.state)}, ${sqlLiteral(p.clinicPincode)}, TRUE`);
        lines.push(`FROM accounts WHERE email = ${sqlLiteral(p.email)}`);
        lines.push(`ON CONFLICT (practitioner_id, address_kind) DO NOTHING;`);
      }
    }
    lines.push('');
  }

  // Admins (All 3 power levels)
  for (const a of QA_TEST_ACCOUNTS.admins) {
    lines.push(`-- Admin (${a.role} / ${a.powerLevel}): ${a.email}`);
    lines.push(`INSERT INTO accounts (primary_role, email, password_hash, auth_provider, email_verified_at, status)`);
    lines.push(`VALUES (${sqlLiteral(a.role)}, ${sqlLiteral(a.email)}, ${sqlLiteral(hashes[a.key])}, 'password', now(), 'active')`);
    lines.push(`ON CONFLICT (email) DO UPDATE SET`);
    lines.push(`  primary_role = EXCLUDED.primary_role,`);
    lines.push(`  password_hash = EXCLUDED.password_hash,`);
    lines.push(`  auth_provider = 'password',`);
    lines.push(`  email_verified_at = COALESCE(accounts.email_verified_at, now()),`);
    lines.push(`  status = 'active';`);
    lines.push('');
  }

  lines.push('COMMIT;');
  return lines.join('\n');
}

export async function seedTestAccounts({ pool = null, passwords, config = env, closePool = false } = {}) {
  const db = pool || getPool();
  const hashes = {};
  for (const [k, pw] of Object.entries(passwords)) {
    hashes[k] = await bcrypt.hash(pw, 12);
  }

  const seeded = [];
  try {
    // 1. Seekers
    for (const s of QA_TEST_ACCOUNTS.seekers) {
      const accRes = await db.query(
        `INSERT INTO accounts (primary_role, email, phone_e164, password_hash, auth_provider, email_verified_at, phone_verified_at, status)
         VALUES ('seeker', $1, $2, $3, 'password', now(), now(), 'active')
         ON CONFLICT (email) DO UPDATE SET
           primary_role      = 'seeker',
           password_hash     = EXCLUDED.password_hash,
           auth_provider     = 'password',
           email_verified_at = COALESCE(accounts.email_verified_at, now()),
           phone_verified_at = COALESCE(accounts.phone_verified_at, now()),
           status            = 'active'
         RETURNING id, email, primary_role, status`,
        [s.email, s.phone, hashes[s.key]],
      );
      const acc = accRes.rows[0];
      await db.query(
        `INSERT INTO seeker_profiles (account_id, display_alias, preferred_languages)
         VALUES ($1, $2, $3)
         ON CONFLICT (account_id) DO UPDATE SET display_alias = EXCLUDED.display_alias`,
        [acc.id, s.displayAlias, s.preferredLanguages],
      );
      seeded.push({ key: s.key, id: acc.id, email: acc.email, role: acc.primary_role, powerLevel: 'client' });
    }

    // 2. Practitioners
    for (const p of QA_TEST_ACCOUNTS.practitioners) {
      const accRes = await db.query(
        `INSERT INTO accounts (primary_role, email, phone_e164, password_hash, auth_provider, email_verified_at, phone_verified_at, status)
         VALUES ('practitioner', $1, $2, $3, 'password', now(), now(), 'active')
         ON CONFLICT (email) DO UPDATE SET
           primary_role      = 'practitioner',
           password_hash     = EXCLUDED.password_hash,
           auth_provider     = 'password',
           email_verified_at = COALESCE(accounts.email_verified_at, now()),
           phone_verified_at = COALESCE(accounts.phone_verified_at, now()),
           status            = 'active'
         RETURNING id, email, primary_role, status`,
        [p.email, p.phone, hashes[p.key]],
      );
      const acc = accRes.rows[0];
      const accountId = acc.id;

      await db.query(
        `INSERT INTO practitioner_profiles (
           account_id, application_code, provisional_code, full_legal_name, public_alias,
           dob, gender, base_state, base_city, is_student_intern, category,
           languages, focus_areas, therapeutic_approaches, consultation_mode,
           practitioner_tier, service_modes, at_home_surcharge_inr, session_fee_inr,
           opt_in_talk_now, short_bio, verification_stage, is_publicly_listed,
           availability_mode, submitted_at, verified_at
         )
         VALUES (
           $1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE, $10,
           $11, $12, $13, $14, $15, $16, $17, $18, TRUE,
           $19, 'verified', TRUE, 'scheduled_only', now(), now()
         )
         ON CONFLICT (account_id) DO UPDATE SET
           practitioner_tier     = EXCLUDED.practitioner_tier,
           consultation_mode     = EXCLUDED.consultation_mode,
           service_modes         = EXCLUDED.service_modes,
           at_home_surcharge_inr = EXCLUDED.at_home_surcharge_inr,
           session_fee_inr       = EXCLUDED.session_fee_inr,
           verification_stage    = 'verified',
           is_publicly_listed    = TRUE`,
        [
          accountId,
          p.applicationCode,
          p.provisionalCode,
          p.fullName,
          p.publicAlias,
          p.dob,
          p.gender,
          p.state,
          p.city,
          p.category,
          p.languages,
          p.focusAreas,
          p.approaches,
          p.consultationMode,
          p.tier,
          p.serviceModes,
          p.atHomeSurchargeInr,
          p.sessionFeeInr,
          p.shortBio,
        ],
      );

      await db.query(
        `INSERT INTO practitioner_credentials (
           practitioner_id, statutory_group, highest_qualification, university_name,
           qualifying_year, degree_mode, experience_years, license_number,
           license_valid_until_year, psv_status, psv_checked_at
         )
         VALUES ($1, $2, $3, $4, $5, 'regular', $6, $7, $8, 'matched', now())
         ON CONFLICT (practitioner_id) DO UPDATE SET
           experience_years = EXCLUDED.experience_years,
           psv_status = 'matched'`,
        [
          accountId,
          p.statutoryGroup,
          p.qualification,
          p.university,
          p.qualifyingYear,
          p.experienceYears,
          p.licenseNumber,
          p.licenseValidUntil,
        ],
      );

      const sealedLine1 = sealField(p.clinicLine1, config);
      await db.query(
        `INSERT INTO practitioner_addresses (
           practitioner_id, address_kind, practice_setting, clinic_name,
           line1_encrypted, city, state, pincode, is_public
         )
         VALUES ($1, 'residential_kyc', $2, $3, $4, $5, $6, $7, FALSE)
         ON CONFLICT (practitioner_id, address_kind) DO NOTHING`,
        [accountId, p.clinicName ? 'private_clinic' : 'online_home', p.clinicName, sealedLine1, p.city, p.state, p.clinicPincode],
      );

      if (p.clinicName) {
        await db.query(
          `INSERT INTO practitioner_addresses (
             practitioner_id, address_kind, practice_setting, clinic_name,
             line1_encrypted, city, state, pincode, is_public
           )
           VALUES ($1, 'practice_clinic', 'private_clinic', $2, $3, $4, $5, $6, TRUE)
           ON CONFLICT (practitioner_id, address_kind) DO NOTHING`,
          [accountId, p.clinicName, sealedLine1, p.city, p.state, p.clinicPincode],
        );
      }

      seeded.push({ key: p.key, id: accountId, email: acc.email, role: acc.primary_role, powerLevel: p.tier });
    }

    // 3. Admins (super_admin = max/all, clinical_reviewer = mid, coordinator = ops)
    for (const a of QA_TEST_ACCOUNTS.admins) {
      const accRes = await db.query(
        `INSERT INTO accounts (primary_role, email, password_hash, auth_provider, email_verified_at, status)
         VALUES ($1, $2, $3, 'password', now(), 'active')
         ON CONFLICT (email) DO UPDATE SET
           primary_role      = EXCLUDED.primary_role,
           password_hash     = EXCLUDED.password_hash,
           auth_provider     = 'password',
           email_verified_at = COALESCE(accounts.email_verified_at, now()),
           status            = 'active'
         RETURNING id, email, primary_role, status`,
        [a.role, a.email, hashes[a.key]],
      );
      const acc = accRes.rows[0];
      seeded.push({ key: a.key, id: acc.id, email: acc.email, role: acc.primary_role, powerLevel: a.powerLevel });
    }

    return seeded;
  } finally {
    if (closePool && !pool) {
      await shutdownPostgres();
    }
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const passwords = resolvePasswords(args, process.env);

  if (args['sql-only'] === 'true') {
    const hashes = {};
    for (const [k, pw] of Object.entries(passwords)) {
      hashes[k] = await bcrypt.hash(pw, 12);
    }
    console.log(buildSqlScript(hashes, env));
    return;
  }

  const seeded = await seedTestAccounts({ passwords, config: env, closePool: true });
  for (const row of seeded) {
    logger.info(`[seed:test-accounts] ready: ${row.email} (role=${row.role}, level=${row.powerLevel}, id=${row.id})`);
  }
}

const isMain =
  process.argv[1] &&
  (import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/')) || process.argv[1].endsWith('seedTestAccounts.js'));

if (isMain) {
  main().catch((err) => {
    console.error(`[seed:test-accounts] Failed: ${err.message}`);
    process.exit(1);
  });
}
