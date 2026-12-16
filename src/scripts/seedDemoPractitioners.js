// backend/src/scripts/seedDemoPractitioners.js
// Optional idempotent developer seeder (`npm run seed:demo`) that populates verified
// Psychologist and Psychologist Gold / Premium professionals so the client booking
// flow (Online, Offline, At Home Premium) can be tested immediately in local development.

import env from '../config/env.js';
import { getPool, shutdownPostgres } from '../core/pgManager.js';
import { sealField } from '../utils/crypto.js';
import logger from '../utils/logger.js';

const DEMO_PRACTITIONERS = [
  {
    email: 'dr.meera.nair@demo.psycbridge.in',
    phone: '+919811100001',
    fullName: 'Dr. Meera Nair',
    publicAlias: 'Dr. Meera Nair (Clinical Psychologist)',
    dob: '1986-04-14',
    gender: 'Female',
    state: 'Karnataka',
    city: 'Bengaluru',
    category: 'Clinical Psychologist',
    qualification: 'M.Phil Clinical Psychology (RCI)',
    university: 'NIMHANS Bengaluru',
    qualifyingYear: 2013,
    experienceYears: 11,
    statutoryGroup: 'RCI',
    licenseNumber: 'A58921-DEMO',
    licenseValidUntil: 2030,
    tier: 'psychologist_gold',
    serviceModes: ['online', 'offline', 'at_home'],
    sessionFeeInr: 1800,
    atHomeSurchargeInr: 1000,
    languages: ['English', 'Hindi', 'Malayalam'],
    focusAreas: ['Anxiety & Panic', 'Trauma & PTSD', 'Workplace Burnout'],
    approaches: ['CBT', 'Trauma-Informed', 'ACT'],
    clinicName: 'Indiranagar Mind & Wellness Clinic',
    clinicLine1: '100 Feet Road, HAL 2nd Stage, Indiranagar',
    clinicPincode: '560038',
    shortBio: 'Senior RCI-licensed clinical psychologist specializing in trauma recovery, anxiety, and executive burnout.',
  },
  {
    email: 'dr.rohan.kulkarni@demo.psycbridge.in',
    phone: '+919811100002',
    fullName: 'Dr. Rohan Kulkarni',
    publicAlias: 'Dr. Rohan Kulkarni (Gold Specialist)',
    dob: '1984-09-22',
    gender: 'Male',
    state: 'Maharashtra',
    city: 'Mumbai',
    category: 'Clinical Psychologist',
    qualification: 'Ph.D. in Psychology',
    university: 'TISS Mumbai',
    qualifyingYear: 2014,
    experienceYears: 10,
    statutoryGroup: 'RCI',
    licenseNumber: 'A64012-DEMO',
    licenseValidUntil: 2031,
    tier: 'psychologist_gold',
    serviceModes: ['online', 'offline', 'at_home'],
    sessionFeeInr: 2000,
    atHomeSurchargeInr: 1200,
    languages: ['English', 'Hindi', 'Marathi'],
    focusAreas: ['Depression & Low Mood', 'Relationships & Couples', 'OCD & Intrusive Thoughts'],
    approaches: ['CBT', 'DBT', 'Family Systems'],
    clinicName: 'Bandra West Behavioural Centre',
    clinicLine1: 'Pali Hill Road, Bandra West',
    clinicPincode: '400050',
    shortBio: 'Experienced couples and mood-disorder specialist offering clinic, online video, and discreet At Home sessions.',
  },
  {
    email: 'ananya.sharma@demo.psycbridge.in',
    phone: '+919811100003',
    fullName: 'Ananya Sharma',
    publicAlias: 'Ananya Sharma (Counselling Psychologist)',
    dob: '1995-07-08',
    gender: 'Female',
    state: 'Delhi (NCT)',
    city: 'New Delhi',
    category: 'Counselling Psychologist',
    qualification: 'M.A. / M.Sc. Clinical or Counselling Psychology',
    university: 'University of Delhi',
    qualifyingYear: 2021,
    experienceYears: 3,
    statutoryGroup: 'NCAHP_OR_ALLIED',
    licenseNumber: null,
    licenseValidUntil: null,
    tier: 'psychologist',
    serviceModes: ['online', 'offline'],
    sessionFeeInr: 900,
    atHomeSurchargeInr: 1000,
    languages: ['English', 'Hindi'],
    focusAreas: ['Academic & Exam Stress', 'Anxiety & Panic', 'Sleep & Insomnia'],
    approaches: ['CBT', 'Person-Centered', 'Mindfulness-Based'],
    clinicName: 'Hauz Khas Care Studio',
    clinicLine1: 'Block C, Hauz Khas Enclave',
    clinicPincode: '110016',
    shortBio: 'Warm, structured counselling psychologist focused on young adults, exam pressure, and everyday stress.',
  },
  {
    email: 'kabir.menon@demo.psycbridge.in',
    phone: '+919811100004',
    fullName: 'Kabir Menon',
    publicAlias: 'Kabir Menon (Psychologist)',
    dob: '1994-02-19',
    gender: 'Male',
    state: 'Karnataka',
    city: 'Bengaluru',
    category: 'Counselling Psychologist',
    qualification: 'M.A. / M.Sc. Applied Psychology',
    university: 'Christ University',
    qualifyingYear: 2020,
    experienceYears: 4,
    statutoryGroup: 'NCAHP_OR_ALLIED',
    licenseNumber: null,
    licenseValidUntil: null,
    tier: 'psychologist',
    serviceModes: ['online'],
    sessionFeeInr: 800,
    atHomeSurchargeInr: 1000,
    languages: ['English', 'Hindi', 'Kannada'],
    focusAreas: ['Workplace Burnout', 'Depression & Low Mood', 'Grief & Bereavement'],
    approaches: ['ACT', 'SFBT', 'REBT'],
    clinicName: null,
    clinicLine1: 'Koramangala 4th Block',
    clinicPincode: '560034',
    shortBio: 'Evidence-based online psychologist supporting tech professionals navigating burnout and life transitions.',
  },
];

async function runSeed() {
  const pool = getPool();
  try {
    for (const p of DEMO_PRACTITIONERS) {
      const accRes = await pool.query(
        `INSERT INTO accounts (primary_role, email, phone_e164, auth_provider, email_verified_at, phone_verified_at, status)
         VALUES ('practitioner', $1, $2, 'otp_only', now(), now(), 'active')
         ON CONFLICT (email) DO UPDATE SET status = 'active'
         RETURNING id`,
        [p.email, p.phone],
      );
      const accountId = accRes.rows[0].id;

      await pool.query(
        `INSERT INTO practitioner_profiles (
           account_id, full_legal_name, public_alias, dob, gender,
           base_state, base_city, is_student_intern, category,
           languages, focus_areas, therapeutic_approaches,
           consultation_mode, practitioner_tier, service_modes,
           at_home_surcharge_inr, session_fee_inr, opt_in_talk_now,
           short_bio, verification_stage, is_publicly_listed, availability_mode,
           submitted_at, verified_at
         )
         VALUES (
           $1, $2, $3, $4, $5, $6, $7, FALSE, $8,
           $9, $10, $11, $12, $13, $14, $15, $16, TRUE,
           $17, 'verified', TRUE, 'scheduled_only', now(), now()
         )
         ON CONFLICT (account_id) DO UPDATE SET
           practitioner_tier     = EXCLUDED.practitioner_tier,
           service_modes         = EXCLUDED.service_modes,
           at_home_surcharge_inr = EXCLUDED.at_home_surcharge_inr,
           session_fee_inr       = EXCLUDED.session_fee_inr,
           verification_stage    = 'verified',
           is_publicly_listed    = TRUE`,
        [
          accountId,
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
          p.serviceModes[0] || 'online',
          p.tier,
          p.serviceModes,
          p.atHomeSurchargeInr,
          p.sessionFeeInr,
          p.shortBio,
        ],
      );

      await pool.query(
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

      if (p.clinicName) {
        await pool.query(
          `INSERT INTO practitioner_addresses (
             practitioner_id, address_kind, practice_setting, clinic_name,
             line1_encrypted, city, state, pincode, is_public
           )
           VALUES ($1, 'practice_clinic', 'private_clinic', $2, $3, $4, $5, $6, TRUE)
           ON CONFLICT (practitioner_id, address_kind) DO NOTHING`,
          [accountId, p.clinicName, sealField(p.clinicLine1, env), p.city, p.state, p.clinicPincode],
        );
      }

      logger.info(`[seed:demo] ensured ${p.tier} -> ${p.fullName} (${p.serviceModes.join(', ')})`);
    }
  } finally {
    await shutdownPostgres();
  }
}

runSeed().catch((err) => {
  logger.error(`[seed:demo] failed: ${err.message}`);
  process.exit(1);
});
