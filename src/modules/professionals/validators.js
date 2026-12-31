// backend/src/modules/professionals/validators.js
// Server-side input validation + strict field allowlisting (prevents mass assignment).
// Collects ALL missing/invalid fields into a single structured `fields` object
// so clients receive actionable feedback on one round trip.

import {
  CATEGORIES,
  CONSULTATION_MODES,
  DEFAULT_AT_HOME_SURCHARGE_INR,
  DEGREE_MODES,
  FOCUS_AREAS,
  GENDERS,
  GOLD_MIN_EXPERIENCE_YEARS,
  LANGUAGES,
  normalizeProfessionalServiceModes,
  PRACTICE_SETTINGS,
  PRACTITIONER_TIER_SET,
  PROFESSIONAL_SERVICE_MODE_SET,
  QUALIFICATIONS,
  resolveStatutoryGroup,
  STATES_AND_UTS,
  THERAPEUTIC_APPROACHES,
} from './constants.js';

export function httpError(statusCode, code, message, extra = {}) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function asTrimmedString(val, maxLen = 500) {
  if (val == null) return '';
  return String(val).trim().slice(0, maxLen);
}

function asNullableString(val, maxLen = 500) {
  const s = asTrimmedString(val, maxLen);
  return s === '' ? null : s;
}

export function normalizeIndianPhone(raw) {
  const digits = String(raw || '').replace(/\D/g, '');
  const ten = digits.length === 12 && digits.startsWith('91')
    ? digits.slice(2)
    : digits.length === 11 && digits.startsWith('0')
      ? digits.slice(1)
      : digits;
  if (!/^[6-9]\d{9}$/.test(ten)) return null;
  return `+91${ten}`;
}

export function normalizeEmail(raw) {
  const s = asTrimmedString(raw, 255).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s)) return null;
  return s;
}

/**
 * Normalizes temporary login ID: accepts "#PB-PROV-481920", "pb-prov-481920", or "PB-PROV-481920".
 */
export function normalizeProvisionalCode(raw) {
  const s = asTrimmedString(raw, 32).replace(/^#/, '').toUpperCase();
  if (!/^PB-PROV-\d{4,8}$/.test(s)) return null;
  return s;
}

/**
 * Strictly allows external https:// URLs only (blocks javascript:, data:, credentials,
 * localhost, and raw private IP ranges to prevent XSS/SSRF hazards).
 */
export function validateSafeExternalUrl(raw) {
  const s = asNullableString(raw, 255);
  if (!s) return { valid: true, value: null };
  let parsed;
  try {
    parsed = new URL(s);
  } catch {
    return { valid: false, reason: 'Enter a valid URL starting with https://.' };
  }
  if (parsed.protocol !== 'https:') {
    return { valid: false, reason: 'Profile URL must use https://.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'Profile URL must not contain embedded credentials.' };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    /^(\d{1,3}\.){3}\d{1,3}$/.test(host) ||
    host.includes(':')
  ) {
    return { valid: false, reason: 'Profile URL must point to a public domain name.' };
  }
  return { valid: true, value: parsed.toString() };
}

function ageFromDob(dobStr) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dobStr)) return -1;
  const d = new Date(`${dobStr}T00:00:00.000Z`);
  if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== dobStr) return -1;
  const now = new Date();
  let age = now.getUTCFullYear() - d.getUTCFullYear();
  const m = now.getUTCMonth() - d.getUTCMonth();
  if (m < 0 || (m === 0 && now.getUTCDate() < d.getUTCDate())) age--;
  return age;
}

function parseGeoCoords(raw, rawLat, rawLng) {
  if (rawLat != null && rawLng != null && rawLat !== '' && rawLng !== '') {
    const lat = Number(rawLat);
    const lng = Number(rawLng);
    if (Number.isFinite(lat) && Number.isFinite(lng) && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180) {
      return { geoLat: Number(lat.toFixed(5)), geoLng: Number(lng.toFixed(5)) };
    }
    return { error: 'Invalid latitude/longitude coordinates.' };
  }
  const str = asNullableString(raw, 64);
  if (!str) return { geoLat: null, geoLng: null };
  const match = str.match(/(-?\d+(?:\.\d+)?)\s*°?\s*,\s*(-?\d+(?:\.\d+)?)\s*°?/);
  if (!match) return { error: 'geoCoords must look like "12.972, 77.594".' };
  const lat = Number(match[1]);
  const lng = Number(match[2]);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
    return { error: 'geoCoords out of range.' };
  }
  return { geoLat: Number(lat.toFixed(5)), geoLng: Number(lng.toFixed(5)) };
}

function validateStringList(raw, allowSet, { min = 0, max = 20, label = 'items', allowCustom = false }) {
  if (raw == null) {
    return min > 0 ? { error: `Select at least ${min} ${label}.` } : { value: [] };
  }
  if (!Array.isArray(raw)) {
    return { error: `${label} must be an array.` };
  }
  const unique = [...new Set(raw.map((x) => asTrimmedString(x, 80)).filter(Boolean))];
  if (!allowCustom) {
    const invalid = unique.filter((x) => !allowSet.has(x));
    if (invalid.length > 0) {
      return { error: `Unsupported ${label}: ${invalid.slice(0, 3).join(', ')}.` };
    }
  }
  if (unique.length < min) {
    return { error: `Select at least ${min} ${label}.` };
  }
  if (unique.length > max) {
    return { error: `Select at most ${max} ${label}.` };
  }
  return { value: unique };
}

export function validatePersonalStep(body = {}) {
  const fields = {};
  const src = body && typeof body === 'object' ? body : {};

  const fullName = asTrimmedString(src.fullName, 160);
  if (fullName.length < 3 || !/^[a-zA-Z][a-zA-Z\s.']*$/.test(fullName)) {
    fields.fullName = 'Full legal name is required (letters, spaces, dots only, min 3 characters).';
  }

  const dob = asTrimmedString(src.dob, 10);
  const age = ageFromDob(dob);
  if (!dob) {
    fields.dob = 'Date of birth is required (YYYY-MM-DD).';
  } else if (age < 18 || age > 85) {
    fields.dob = 'Practitioners must be between 18 and 85 years old.';
  }

  const gender = asTrimmedString(src.gender, 32);
  if (!gender || !GENDERS.has(gender)) {
    fields.gender = `Select a valid gender (${[...GENDERS].join(', ')}).`;
  }

  const state = asTrimmedString(src.state, 64);
  if (!state || !STATES_AND_UTS.has(state)) {
    fields.state = 'Select a valid Indian State or Union Territory.';
  }

  const city = asTrimmedString(src.city, 80);
  if (city.length < 2) {
    fields.city = 'City / base location is required (min 2 characters).';
  }

  const rawEmail = asNullableString(src.email, 255);
  const rawPhone = asNullableString(src.phone, 32);

  let email = null;
  if (rawEmail) {
    email = normalizeEmail(rawEmail);
    if (!email) {
      fields.email = 'Enter a valid email address.';
    }
  }

  let phoneE164 = null;
  if (rawPhone) {
    phoneE164 = normalizeIndianPhone(rawPhone);
    if (!phoneE164) {
      fields.phone = 'Enter a valid 10-digit Indian mobile number starting with 6–9.';
    }
  }

  // Allow starting registration with email OR phone (or both); email verification is mandatory before submit.
  if (!rawEmail && !rawPhone) {
    fields.email = 'Provide at least an email address or a 10-digit Indian mobile number.';
  }

  const publicAlias = asNullableString(src.publicAlias, 60);
  const urlCheck = validateSafeExternalUrl(src.linkedinOrProfileUrl);
  if (!urlCheck.valid) {
    fields.linkedinOrProfileUrl = urlCheck.reason;
  }

  const geo = parseGeoCoords(src.geoCoords, src.geoLat, src.geoLng);
  if (geo.error) {
    fields.geoCoords = geo.error;
  }

  if (Object.keys(fields).length > 0) {
    throw httpError(400, 'VALIDATION_ERROR', 'Please fix the highlighted personal details.', { fields });
  }

  return {
    fullName,
    dob,
    gender,
    state,
    city,
    email,
    phoneE164,
    publicAlias,
    linkedinUrl: urlCheck.value,
    geoLat: geo.geoLat,
    geoLng: geo.geoLng,
  };
}

export function validateOtpChannel(body = {}) {
  const channel = asTrimmedString(body?.channel, 16).toLowerCase();
  if (channel !== 'phone' && channel !== 'email') {
    throw httpError(400, 'VALIDATION_ERROR', 'channel must be "phone" or "email".', {
      fields: { channel: 'Choose either phone or email.' },
    });
  }
  return channel;
}

export function validateOtpSendBody(body = {}) {
  const channel = validateOtpChannel(body);
  const rawEmail = asNullableString(body?.email, 255);
  const rawPhone = asNullableString(body?.phone, 32);
  let email = null;
  let phoneE164 = null;

  if (rawEmail) {
    email = normalizeEmail(rawEmail);
    if (!email) {
      throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid email address.', {
        fields: { email: 'Enter a valid email address.' },
      });
    }
  }
  if (rawPhone) {
    phoneE164 = normalizeIndianPhone(rawPhone);
    if (!phoneE164) {
      throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid 10-digit Indian mobile number starting with 6–9.', {
        fields: { phone: 'Enter a valid 10-digit Indian mobile number.' },
      });
    }
  }
  return { channel, email, phoneE164 };
}

export function validateOtpCode(rawCode) {
  const code = asTrimmedString(rawCode, 10);
  if (!/^\d{6}$/.test(code)) {
    throw httpError(400, 'VALIDATION_ERROR', 'OTP code must be exactly 6 numeric digits.', {
      fields: { code: 'Enter a valid 6-digit OTP code.' },
    });
  }
  return code;
}

export function validateLicensePrecheck(body = {}) {
  const fields = {};
  const isStudent = Boolean(body?.isStudent);
  const category = asTrimmedString(body?.category, 80);
  const statutoryGroup = category
    ? resolveStatutoryGroup(category, isStudent)
    : asTrimmedString(body?.statutoryGroup, 24);

  if (!['NMC', 'RCI', 'NCAHP_OR_ALLIED', 'STUDENT_SUPERVISED'].includes(statutoryGroup)) {
    fields.statutoryGroup = 'Provide a valid category or statutoryGroup (NMC, RCI, NCAHP_OR_ALLIED, STUDENT_SUPERVISED).';
  }
  const licenseNo = asTrimmedString(body?.licenseNo, 64);
  if (licenseNo.length < 4) {
    fields.licenseNo = 'Registration / license number must be at least 4 characters.';
  }
  const stateMedicalCouncil = asNullableString(body?.stateMedicalCouncil, 120);
  if (statutoryGroup === 'NMC' && !stateMedicalCouncil) {
    fields.stateMedicalCouncil = 'State Medical Council is required for NMC registration lookup.';
  }
  if (Object.keys(fields).length > 0) {
    throw httpError(400, 'VALIDATION_ERROR', 'Invalid license pre-check input.', { fields });
  }
  return { statutoryGroup, licenseNo, stateMedicalCouncil };
}

function validateAddressBlock(addr, prefix, fields) {
  const src = addr && typeof addr === 'object' ? addr : {};
  const line1 = asTrimmedString(src.line1, 200);
  const line2 = asNullableString(src.line2, 200);
  const city = asTrimmedString(src.city, 80);
  const state = asTrimmedString(src.state, 64);
  const pincode = asTrimmedString(src.pincode, 6);

  if (line1.length < 6) fields[`${prefix}.line1`] = 'Address line 1 must be at least 6 characters.';
  if (city.length < 2) fields[`${prefix}.city`] = 'City is required.';
  if (!state || !STATES_AND_UTS.has(state)) fields[`${prefix}.state`] = 'Select a valid State / UT.';
  if (!/^[1-9]\d{5}$/.test(pincode)) fields[`${prefix}.pincode`] = 'Enter a valid 6-digit Indian PIN code.';

  return { line1, line2, city, state, pincode };
}

export function validateSubmitPayload(body = {}) {
  const fields = {};
  const src = body && typeof body === 'object' ? body : {};
  const p = src.practice && typeof src.practice === 'object' ? src.practice : {};
  const a = src.addresses && typeof src.addresses === 'object' ? src.addresses : {};
  const c = src.compliance && typeof src.compliance === 'object' ? src.compliance : {};

  // Practice & Academic
  const isStudent = Boolean(p.isStudent);
  const category = asTrimmedString(p.category, 80);
  if (!category || !CATEGORIES.has(category)) {
    fields['practice.category'] = 'Select a valid professional category.';
  }
  const customCategory = category === 'Other — specify below' ? asNullableString(p.otherCategory ?? p.customCategory, 120) : null;
  if (category === 'Other — specify below' && (!customCategory || customCategory.length < 3)) {
    fields['practice.otherCategory'] = 'Specify your custom professional category (min 3 characters).';
  }

  const qualification = asTrimmedString(p.qualification, 120);
  if (!qualification || !QUALIFICATIONS.has(qualification)) {
    fields['practice.qualification'] = 'Select a valid highest qualification.';
  }
  const customQualification =
    qualification === 'Other — specify below' ? asNullableString(p.otherQualification ?? p.customQualification, 160) : null;
  if (qualification === 'Other — specify below' && (!customQualification || customQualification.length < 3)) {
    fields['practice.otherQualification'] = 'Specify your qualification (min 3 characters).';
  }

  const university = asTrimmedString(p.university, 200);
  if (university.length < 3) {
    fields['practice.university'] = 'Awarding university or college name is required.';
  }

  const currentYear = new Date().getFullYear();
  const qualifyingYear = Number.parseInt(String(p.qualifyingYear ?? ''), 10);
  const maxYear = isStudent ? 2035 : currentYear;
  if (Number.isNaN(qualifyingYear) || qualifyingYear < 1965 || qualifyingYear > maxYear) {
    fields['practice.qualifyingYear'] = isStudent
      ? 'Expected completion year must be between 1965 and 2035.'
      : `Passing year must be between 1965 and ${maxYear}.`;
  }

  const degreeMode = asTrimmedString(p.degreeMode, 28);
  if (!DEGREE_MODES.has(degreeMode)) {
    fields['practice.degreeMode'] = 'degreeMode must be "regular" or "distance_or_part_time".';
  }

  const experienceYears = Number.parseInt(String(p.experienceYears ?? ''), 10);
  if (Number.isNaN(experienceYears) || experienceYears < 0 || experienceYears > 60) {
    fields['practice.experienceYears'] = 'Years of experience must be between 0 and 60.';
  }

  // Server computes statutory group (never trusts client-claimed statutoryGroup!)
  const statutoryGroup = resolveStatutoryGroup(category, isStudent);
  const licenseNo = asNullableString(p.licenseNo, 64);
  const stateMedicalCouncil = statutoryGroup === 'NMC' ? asNullableString(p.stateMedicalCouncil, 120) : null;
  const licenseYearRaw = statutoryGroup === 'NMC' ? Number.parseInt(String(p.licenseYear ?? ''), 10) : null;
  const licenseValidUntilRaw = statutoryGroup === 'RCI' ? Number.parseInt(String(p.licenseValidUntil ?? ''), 10) : null;
  const supervisorName = isStudent ? asNullableString(p.supervisorName, 160) : null;
  const supervisorCredential = isStudent ? asNullableString(p.supervisorCredential, 160) : null;

  if (statutoryGroup === 'STUDENT_SUPERVISED') {
    if (!supervisorName || supervisorName.length < 3) {
      fields['practice.supervisorName'] = 'Clinical supervisor full name is required for students / interns.';
    }
    if (!supervisorCredential || supervisorCredential.length < 4) {
      fields['practice.supervisorCredential'] = 'Supervisor RCI / NMC ID or faculty title is required.';
    }
  } else if (statutoryGroup === 'NMC') {
    if (!licenseNo || licenseNo.length < 4) {
      fields['practice.licenseNo'] = 'SMC / NMC registration number is mandatory for Psychiatrists.';
    }
    if (!stateMedicalCouncil) {
      fields['practice.stateMedicalCouncil'] = 'Registering State Medical Council is mandatory for Psychiatrists.';
    }
    if (Number.isNaN(licenseYearRaw) || licenseYearRaw < 1965 || licenseYearRaw > currentYear) {
      fields['practice.licenseYear'] = `Council registration year must be between 1965 and ${currentYear}.`;
    }
  } else if (statutoryGroup === 'RCI') {
    if (!licenseNo || licenseNo.length < 4) {
      fields['practice.licenseNo'] = 'Active RCI CRR number is mandatory for Clinical / Rehabilitation Psychologists.';
    }
    if (Number.isNaN(licenseValidUntilRaw) || licenseValidUntilRaw < currentYear || licenseValidUntilRaw > 2050) {
      fields['practice.licenseValidUntil'] = `RCI license valid-until year must be between ${currentYear} and 2050.`;
    }
  } else if (licenseNo && licenseNo.length < 4) {
    fields['practice.licenseNo'] = 'If provided, NCAHP / Allied council ID must be at least 4 characters.';
  }

  const langsCheck = validateStringList(p.languages, LANGUAGES, { min: 1, max: 20, label: 'languages', allowCustom: true });
  if (langsCheck.error) fields['practice.languages'] = langsCheck.error;

  const focusCheck = validateStringList(p.focusAreas, FOCUS_AREAS, { min: 1, max: 8, label: 'focus areas', allowCustom: true });
  if (focusCheck.error) fields['practice.focusAreas'] = focusCheck.error;

  const approachesCheck = validateStringList(p.therapeuticApproaches, THERAPEUTIC_APPROACHES, {
    min: 0,
    max: 10,
    label: 'therapeutic approaches',
  });
  if (approachesCheck.error) fields['practice.therapeuticApproaches'] = approachesCheck.error;

  // Practitioner tier ('psychologist' | 'psychologist_gold')
  const rawTier = asNullableString(p.practitionerTier ?? p.tier, 24);
  const practitionerTier = rawTier ? rawTier.toLowerCase() : 'psychologist';
  if (!PRACTITIONER_TIER_SET.has(practitionerTier)) {
    fields['practice.practitionerTier'] = 'Select a valid tier ("psychologist" or "psychologist_gold").';
  } else if (practitionerTier === 'psychologist_gold') {
    if (isStudent) {
      fields['practice.practitionerTier'] =
        'Student interns are not eligible for Psychologist Gold / Premium tier.';
    } else if (Number.isNaN(experienceYears) || experienceYears < GOLD_MIN_EXPERIENCE_YEARS) {
      fields['practice.practitionerTier'] =
        `Psychologist Gold / Premium requires at least ${GOLD_MIN_EXPERIENCE_YEARS} years of clinical experience.`;
    }
  }

  // Service modes for professionals (supports 'online', 'offline', 'hybrid', 'at_home') + backward-compat modality
  let serviceModes = [];
  if (Array.isArray(p.serviceModes) && p.serviceModes.length > 0) {
    const cleanedModes = [...new Set(p.serviceModes.map((m) => asTrimmedString(m, 24).toLowerCase()).filter(Boolean))];
    const invalidModes = cleanedModes.filter((m) => !PROFESSIONAL_SERVICE_MODE_SET.has(m));
    if (invalidModes.length > 0) {
      fields['practice.serviceModes'] =
        'Supported service modes are online, offline, hybrid, and at_home.';
    } else {
      if (cleanedModes.includes('at_home') && practitionerTier !== 'psychologist_gold') {
        fields['practice.serviceModes'] =
          'At Home (Premium) consultations are only available for Psychologist Gold / Premium professionals.';
      }
      serviceModes = cleanedModes;
    }
  }

  const rawModality = asTrimmedString(p.modality, 24).toLowerCase();
  let modality = rawModality;
  if (!modality && serviceModes.length > 0) {
    modality =
      serviceModes.includes('hybrid')
        ? 'hybrid'
        : serviceModes.includes('online')
          ? 'online'
          : serviceModes.includes('offline')
            ? 'offline'
            : 'at_home';
  }
  if (!CONSULTATION_MODES.has(modality)) {
    fields['practice.modality'] = 'Select a valid consultation mode.';
  }
  if (serviceModes.length === 0 && CONSULTATION_MODES.has(modality)) {
    serviceModes = normalizeProfessionalServiceModes({
      consultationMode: modality,
      tier: practitionerTier,
    });
  }

  const rawAtHomeSurcharge =
    p.atHomeSurchargeInr === undefined || p.atHomeSurchargeInr === null || p.atHomeSurchargeInr === ''
      ? DEFAULT_AT_HOME_SURCHARGE_INR
      : p.atHomeSurchargeInr;
  const atHomeSurchargeInr = Number.parseInt(String(rawAtHomeSurcharge), 10);
  if (Number.isNaN(atHomeSurchargeInr) || atHomeSurchargeInr < 0 || atHomeSurchargeInr > 15000) {
    fields['practice.atHomeSurchargeInr'] = 'At Home premium fee must be between ₹0 and ₹15,000.';
  }

  const rawFee = p.sessionFeeInr === undefined || p.sessionFeeInr === null || p.sessionFeeInr === '' ? 0 : p.sessionFeeInr;
  const sessionFeeInr = Number.parseInt(String(rawFee), 10);
  if (Number.isNaN(sessionFeeInr) || sessionFeeInr < 0 || sessionFeeInr > 20000) {
    fields['practice.sessionFeeInr'] = 'Session fee must be between ₹0 and ₹20,000.';
  }

  const hasIndemnityInsurance = Boolean(p.hasIndemnityInsurance);
  const indemnityPolicyNo = hasIndemnityInsurance ? asNullableString(p.indemnityPolicyNo, 100) : null;

  // Addresses
  const practiceSetting = asTrimmedString(a.practiceSetting, 24);
  if (!PRACTICE_SETTINGS.has(practiceSetting)) {
    fields['addresses.practiceSetting'] = 'Select a valid primary practice setting.';
  }
  const sameAsResidential = Boolean(a.sameAsResidential);
  const residentialAddress = validateAddressBlock(a.residentialAddress, 'addresses.residentialAddress', fields);

  const hasInPerson =
    modality === 'in_person' ||
    modality === 'hybrid' ||
    modality === 'offline' ||
    serviceModes.includes('offline') ||
    serviceModes.includes('hybrid');
  const clinicName = asNullableString(a.clinicName, 160);
  if (hasInPerson && (!clinicName || clinicName.length < 3)) {
    fields['addresses.clinicName'] = 'Clinic or hospital name is required for in-person consultations.';
  }

  const requiresSeparateClinicAddr = (hasInPerson || practiceSetting !== 'online_home') && !sameAsResidential;
  const practiceAddress = requiresSeparateClinicAddr
    ? validateAddressBlock(a.practiceAddress, 'addresses.practiceAddress', fields)
    : null;

  const payoutUpi = asNullableString(a.payoutUpiOrBankNote ?? a.payoutUpi, 100);
  if (payoutUpi && !/^[a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,32}$/.test(payoutUpi)) {
    fields['addresses.payoutUpiOrBankNote'] = 'Enter a valid UPI ID (e.g. name@okicici) or leave it blank (optional).';
  }

  // Legal Declarations
  if (c.acceptedGoodStandingNoSanctions !== true) {
    fields['compliance.acceptedGoodStandingNoSanctions'] = 'Good Standing & No Disciplinary Sanctions declaration is mandatory.';
  }
  if (c.acceptedIndianTelehealthAndDpdp !== true) {
    fields['compliance.acceptedIndianTelehealthAndDpdp'] = 'MHCA 2017, Telemedicine Guidelines & DPDP Act 2023 consent is mandatory.';
  }

  // Optional personal update passed along at submit (validated if present)
  let personal = null;
  if (src.personal && typeof src.personal === 'object') {
    try {
      personal = validatePersonalStep(src.personal);
    } catch (e) {
      if (e.fields) {
        for (const [k, v] of Object.entries(e.fields)) fields[`personal.${k}`] = v;
      }
    }
  }

  if (Object.keys(fields).length > 0) {
    throw httpError(400, 'INCOMPLETE_APPLICATION', 'Application has missing or invalid fields.', { fields });
  }

  return {
    personal,
    practice: {
      isStudent,
      category,
      customCategory,
      qualification,
      customQualification,
      university,
      qualifyingYear,
      degreeMode,
      experienceYears,
      statutoryGroup,
      licenseNo,
      stateMedicalCouncil,
      licenseYear: statutoryGroup === 'NMC' ? licenseYearRaw : null,
      licenseValidUntil: statutoryGroup === 'RCI' ? licenseValidUntilRaw : null,
      licenseExpiresOn: statutoryGroup === 'RCI' && licenseValidUntilRaw ? `${licenseValidUntilRaw}-12-31` : null,
      supervisorName,
      supervisorCredential,
      languages: langsCheck.value,
      focusAreas: focusCheck.value,
      therapeuticApproaches: approachesCheck.value,
      modality,
      practitionerTier,
      serviceModes,
      atHomeSurchargeInr,
      sessionFeeInr,
      optInTalkNow: p.optInTalkNowFreeQueue === undefined ? true : Boolean(p.optInTalkNowFreeQueue),
      associationMembership: asNullableString(p.associationMembership, 160),
      hasIndemnityInsurance,
      indemnityPolicyNo,
      shortBio: asNullableString(p.shortBio, 500),
    },
    addresses: {
      practiceSetting,
      sameAsResidential,
      clinicName,
      residentialAddress,
      practiceAddress,
      hasInPerson,
      payoutUpi,
    },
  };
}

/**
 * Parses login identifier — supports Temporary Login ID ("PB-PROV-481920"),
 * Indian mobile number ("9876543210" / "+919876543210"), or email address.
 */
export function validateLoginIdentifier(body = {}) {
  const raw = asTrimmedString(body?.identifier ?? body?.provisionalId ?? body?.phone ?? body?.email, 255);
  if (!raw) {
    throw httpError(400, 'VALIDATION_ERROR', 'Provide your Temporary Login ID (PB-PROV-XXXXXX), mobile number, or email.', {
      fields: { identifier: 'Required.' },
    });
  }

  const preferredChannel = body?.channel ? asTrimmedString(body.channel, 16).toLowerCase() : null;
  if (preferredChannel && preferredChannel !== 'phone' && preferredChannel !== 'email') {
    throw httpError(400, 'VALIDATION_ERROR', 'preferred channel must be "phone" or "email".', {
      fields: { channel: 'Must be phone or email.' },
    });
  }

  const prov = normalizeProvisionalCode(raw);
  if (prov) return { kind: 'provisional_code', value: prov, preferredChannel };

  const email = normalizeEmail(raw);
  if (email) return { kind: 'email', value: email, preferredChannel: 'email' };

  const phone = normalizeIndianPhone(raw);
  if (phone) return { kind: 'phone', value: phone, preferredChannel: 'phone' };

  throw httpError(400, 'VALIDATION_ERROR', 'Enter a valid Temporary Login ID (PB-PROV-XXXXXX), 10-digit mobile number, or email.', {
    fields: { identifier: 'Unrecognized identifier format.' },
  });
}

export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 128;

export function validateNewPassword(rawPassword, fieldName = 'newPassword') {
  if (typeof rawPassword !== 'string' || rawPassword.length < MIN_PASSWORD_LENGTH || rawPassword.trim().length === 0) {
    throw httpError(
      400,
      'VALIDATION_ERROR',
      `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`,
      { fields: { [fieldName]: `Enter at least ${MIN_PASSWORD_LENGTH} characters.` } },
    );
  }
  if (rawPassword.length > MAX_PASSWORD_LENGTH) {
    throw httpError(
      400,
      'VALIDATION_ERROR',
      `Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`,
      { fields: { [fieldName]: `Maximum length is ${MAX_PASSWORD_LENGTH} characters.` } },
    );
  }
  return rawPassword;
}

export function validatePasswordLoginBody(body = {}) {
  const parsed = validateLoginIdentifier(body);
  const password = typeof body?.password === 'string' ? body.password : '';
  if (!password || password.length > MAX_PASSWORD_LENGTH) {
    throw httpError(400, 'VALIDATION_ERROR', 'Enter your password.', {
      fields: { password: 'Password is required.' },
    });
  }
  return { parsed, password };
}

export function validateSetPasswordBody(body = {}) {
  const rawNew = body?.newPassword ?? body?.password;
  const newPassword = validateNewPassword(rawNew, 'newPassword');
  if (body?.confirmPassword !== undefined && body.confirmPassword !== newPassword) {
    throw httpError(400, 'VALIDATION_ERROR', 'New password and confirmation do not match.', {
      fields: { confirmPassword: 'Passwords do not match.' },
    });
  }
  const currentPassword =
    typeof body?.currentPassword === 'string' && body.currentPassword.length > 0
      ? body.currentPassword.slice(0, MAX_PASSWORD_LENGTH)
      : null;
  return { currentPassword, newPassword };
}

export function validateForgotPasswordCompleteBody(body = {}) {
  const rawNew = body?.newPassword ?? body?.password;
  const newPassword = validateNewPassword(rawNew, 'newPassword');
  if (body?.confirmPassword !== undefined && body.confirmPassword !== newPassword) {
    throw httpError(400, 'VALIDATION_ERROR', 'New password and confirmation do not match.', {
      fields: { confirmPassword: 'Passwords do not match.' },
    });
  }

  const resetToken = asNullableString(body?.resetToken, 200);
  if (resetToken) {
    return { mode: 'ticket', resetToken, newPassword };
  }

  const parsed = validateLoginIdentifier(body);
  const code = validateOtpCode(body?.code ?? body?.otp);
  return { mode: 'otp', parsed, code, newPassword };
}
