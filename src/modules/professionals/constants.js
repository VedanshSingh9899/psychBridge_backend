// backend/src/modules/professionals/constants.js
// Canonical domain allowlists aligned with docs/PROFESSIONAL_REGISTRATION_STATUS.md
// and web/lib/professional-registration-api.ts.

export const DOC_KINDS = Object.freeze([
  'govt_id',
  'degree',
  'license',
  'signature',
  'clinic_proof',
  'supporting_doc',
]);

export const DOC_KIND_SET = new Set(DOC_KINDS);

export const GENDERS = new Set([
  'Female',
  'Male',
  'Non-binary / Other',
  'Prefer not to say',
]);

export const DEGREE_MODES = new Set(['regular', 'distance_or_part_time']);

export const CONSULTATION_MODES = new Set([
  'online_chat_audio',
  'online_video',
  'in_person',
  'hybrid',
  'online',
  'offline',
  'at_home',
]);

// Canonical client-facing service modes (strictly 3 options — NO "hybrid")
export const CLIENT_SERVICE_MODES = Object.freeze(['online', 'offline', 'at_home']);
export const CLIENT_SERVICE_MODE_SET = new Set(CLIENT_SERVICE_MODES);

// Practitioner-facing service modes (includes 'hybrid', stored as-is)
export const PROFESSIONAL_SERVICE_MODES = Object.freeze(['online', 'offline', 'hybrid', 'at_home']);
export const PROFESSIONAL_SERVICE_MODE_SET = new Set(PROFESSIONAL_SERVICE_MODES);

export const DEFAULT_AT_HOME_SURCHARGE_INR = 1000;
export const GOLD_MIN_EXPERIENCE_YEARS = 5;

export const CLIENT_SERVICE_MODE_META = Object.freeze({
  online: Object.freeze({
    id: 'online',
    label: 'Online',
    subtitle: 'Encrypted in-app video consultation — internal call link generated & sent automatically',
    isPremium: false,
    requiresGoldTier: false,
  }),
  offline: Object.freeze({
    id: 'offline',
    label: 'Offline',
    subtitle: 'In-person clinic consultation at a verified practice address',
    isPremium: false,
    requiresGoldTier: false,
  }),
  at_home: Object.freeze({
    id: 'at_home',
    label: 'At Home',
    badge: 'Premium',
    subtitle: 'Private in-home consultation with an experienced Psychologist Gold / Premium clinician',
    isPremium: true,
    requiresGoldTier: true,
    defaultSurchargeInr: DEFAULT_AT_HOME_SURCHARGE_INR,
  }),
});

export const PRACTITIONER_TIERS = Object.freeze(['psychologist', 'psychologist_gold']);
export const PRACTITIONER_TIER_SET = new Set(PRACTITIONER_TIERS);

export const PRACTITIONER_TIER_META = Object.freeze({
  psychologist: Object.freeze({
    id: 'psychologist',
    label: 'Psychologist',
    shortLabel: 'Standard',
    description: 'Verified mental health professional eligible for standard Online and Offline bookings.',
    isPremiumEligible: false,
    eligibleServiceModes: Object.freeze(['online', 'offline']),
    defaultBaseFeeInr: 800,
  }),
  psychologist_gold: Object.freeze({
    id: 'psychologist_gold',
    label: 'Psychologist Gold / Premium',
    shortLabel: 'Gold / Premium',
    description:
      'Experienced senior professional (5+ years or board-designated) eligible for both standard (Online, Offline) and premium (At Home) bookings.',
    isPremiumEligible: true,
    eligibleServiceModes: Object.freeze(['online', 'offline', 'at_home']),
    defaultBaseFeeInr: 1500,
  }),
});

export function getTierMeta(tier) {
  return PRACTITIONER_TIER_META[tier] || PRACTITIONER_TIER_META.psychologist;
}

/**
 * Normalizes practitioner service modes to strictly client-safe options:
 * ['online', 'offline', 'at_home'] — NEVER returns 'hybrid'.
 */
export function normalizeClientServiceModes({ serviceModes, consultationMode, tier = 'psychologist' } = {}) {
  const isGold = tier === 'psychologist_gold';
  const result = new Set();

  if (Array.isArray(serviceModes) && serviceModes.length > 0) {
    for (const raw of serviceModes) {
      const m = String(raw || '').trim().toLowerCase();
      if (m === 'online' || m === 'online_video' || m === 'online_chat_audio') result.add('online');
      else if (m === 'offline' || m === 'in_person') result.add('offline');
      else if (m === 'at_home' && isGold) result.add('at_home');
      else if (m === 'hybrid') {
        result.add('online');
        result.add('offline');
      }
    }
  } else if (consultationMode) {
    const cm = String(consultationMode).trim().toLowerCase();
    if (cm === 'online' || cm === 'online_video' || cm === 'online_chat_audio') {
      result.add('online');
    } else if (cm === 'offline' || cm === 'in_person') {
      result.add('offline');
    } else if (cm === 'hybrid') {
      result.add('online');
      result.add('offline');
    } else if (cm === 'at_home') {
      if (isGold) result.add('at_home');
      else result.add('online');
    }
  }

  if (result.size === 0) {
    result.add('online');
  }

  // Deterministic order: online, offline, at_home
  return CLIENT_SERVICE_MODES.filter((mode) => result.has(mode) && (mode !== 'at_home' || isGold));
}

/**
 * Normalizes practitioner service modes while preserving 'hybrid' as stored.
 * Used for practitioner-facing and admin-facing reads/writes (NOT client booking APIs).
 */
export function normalizeProfessionalServiceModes({ serviceModes, consultationMode, tier = 'psychologist' } = {}) {
  const isGold = tier === 'psychologist_gold';
  const result = new Set();

  if (Array.isArray(serviceModes) && serviceModes.length > 0) {
    for (const raw of serviceModes) {
      const m = String(raw || '').trim().toLowerCase();
      if (m === 'online' || m === 'online_video' || m === 'online_chat_audio') result.add('online');
      else if (m === 'offline' || m === 'in_person') result.add('offline');
      else if (m === 'hybrid') result.add('hybrid');
      else if (m === 'at_home' && isGold) result.add('at_home');
    }
  } else if (consultationMode) {
    const cm = String(consultationMode).trim().toLowerCase();
    if (cm === 'online' || cm === 'online_video' || cm === 'online_chat_audio') result.add('online');
    else if (cm === 'offline' || cm === 'in_person') result.add('offline');
    else if (cm === 'hybrid') result.add('hybrid');
    else if (cm === 'at_home') result.add(isGold ? 'at_home' : 'online');
  }

  if (result.size === 0) {
    result.add('online');
  }

  // Deterministic order: online, offline, hybrid, at_home
  return PROFESSIONAL_SERVICE_MODES.filter((mode) => result.has(mode) && (mode !== 'at_home' || isGold));
}

export const PRACTICE_SETTINGS = new Set([
  'online_home',
  'private_clinic',
  'hospital_opd',
  'institution_ngo',
]);

export const CATEGORIES = new Set([
  'Clinical Psychologist',
  'Counselling Psychologist',
  'Psychiatrist (MD / DNB / DPM)',
  'Rehabilitation Psychologist',
  'Child & Adolescent Psychologist',
  'Neuropsychologist',
  'Couple & Family Therapist',
  'Health / Behavioural Medicine Psychologist',
  'Organisational / Industrial Psychologist',
  'Educational / School Psychologist',
  'Addiction / De-addiction Counsellor',
  'Art / Music / Dance-Movement Therapist',
  'Mental Health Social Worker',
  'Peer Listener (supervised)',
  'Other — specify below',
]);

export const QUALIFICATIONS = new Set([
  'M.Phil Clinical Psychology (RCI)',
  'M.Clin.Psy / Psy.D. (RCI)',
  'MBBS + M.D. / DNB / DPM Psychiatry',
  'M.A. / M.Sc. Clinical or Counselling Psychology',
  'M.A. / M.Sc. Applied Psychology',
  'Ph.D. in Psychology',
  'PG Diploma (Counselling / Guidance / Clinical)',
  'MSW (Medical & Psychiatric Social Work)',
  'B.A. / B.Sc. Psychology (Student / Supervised Intern)',
  'Other — specify below',
]);

export const STATES_AND_UTS = new Set([
  'Andhra Pradesh', 'Arunachal Pradesh', 'Assam', 'Bihar', 'Chhattisgarh', 'Delhi (NCT)', 'Goa', 'Gujarat',
  'Haryana', 'Himachal Pradesh', 'Jammu & Kashmir', 'Jharkhand', 'Karnataka', 'Kerala', 'Ladakh', 'Madhya Pradesh',
  'Maharashtra', 'Manipur', 'Meghalaya', 'Mizoram', 'Nagaland', 'Odisha', 'Puducherry', 'Punjab', 'Rajasthan',
  'Sikkim', 'Tamil Nadu', 'Telangana', 'Tripura', 'Uttar Pradesh', 'Uttarakhand', 'West Bengal',
  'Andaman & Nicobar Islands', 'Chandigarh', 'Dadra & Nagar Haveli and Daman & Diu', 'Lakshadweep',
]);

export const LANGUAGES = new Set([
  'English', 'Hindi', 'Bengali', 'Marathi', 'Telugu', 'Tamil', 'Gujarati', 'Urdu', 'Kannada', 'Malayalam',
  'Odia', 'Punjabi', 'Assamese', 'Maithili', 'Nepali', 'Konkani', 'Tulu', 'Kashmiri', 'Sindhi', 'Meitei',
]);

export const FOCUS_AREAS = new Set([
  'Anxiety & Panic',
  'Depression & Low Mood',
  'Trauma & PTSD',
  'Workplace Burnout',
  'Relationships & Couples',
  'OCD & Intrusive Thoughts',
  'Academic & Exam Stress',
  'Grief & Bereavement',
  'LGBTQIA+ Affirmative Care',
  'Sleep & Insomnia',
  'Addiction & Recovery',
  'Child & Adolescent Care',
]);

export const THERAPEUTIC_APPROACHES = new Set([
  'CBT',
  'DBT',
  'ACT',
  'Trauma-Informed',
  'REBT',
  'Psychodynamic',
  'Person-Centered',
  'Mindfulness-Based',
  'SFBT',
  'SFBT (Solution-Focused)',
  'Family Systems',
]);

export const OTP_PURPOSES = new Set(['register_phone', 'register_email', 'login', 'password_reset']);

export function resolveStatutoryGroup(category, isStudent) {
  if (isStudent) return 'STUDENT_SUPERVISED';
  if (category === 'Psychiatrist (MD / DNB / DPM)') return 'NMC';
  if (category === 'Clinical Psychologist' || category === 'Rehabilitation Psychologist') return 'RCI';
  return 'NCAHP_OR_ALLIED';
}

export function requiredDocumentsFor(statutoryGroup) {
  const base = ['govt_id', 'degree', 'signature'];
  if (statutoryGroup === 'NMC' || statutoryGroup === 'RCI') {
    base.splice(2, 0, 'license');
  }
  return base;
}

export function capabilitiesForStage(verificationStage) {
  const isVerified = verificationStage === 'verified';
  return {
    unlocked: [
      'dashboard_navigation',
      'profile_bio_edit',
      'availability_schedule_setup',
      'telehealth_preflight_test',
      'sandbox_soap_templates',
      ...(isVerified
        ? [
            'live_client_consultations',
            'talk_now_matching_pool',
            'public_directory_listing',
            'circle_referrals',
            'payout_withdrawals',
          ]
        : []),
    ],
    locked: isVerified
      ? []
      : [
          'live_client_consultations',
          'talk_now_matching_pool',
          'public_directory_listing',
          'circle_referrals',
          'payout_withdrawals',
        ],
  };
}
