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
]);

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

export const OTP_PURPOSES = new Set(['register_phone', 'register_email', 'login']);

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
