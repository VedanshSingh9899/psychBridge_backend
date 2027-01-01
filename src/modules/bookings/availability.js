// backend/src/modules/bookings/availability.js
// Professional availability validation & IST (Asia/Kolkata, UTC+05:30) slot calculation.

import { httpError } from '../professionals/validators.js';

const IST_OFFSET_MS = 330 * 60 * 1000; // Asia/Kolkata fixed UTC+05:30 (no DST)
const ALLOWED_SLOT_DURATIONS = new Set([15, 30, 45, 60]);
const ALLOWED_SLOT_MODALITIES = new Set([
  'online',
  'offline',
  'at_home',
  'any',
  'online_chat_audio',
  'online_video',
  'in_person',
  'hybrid',
]);
const TIME_RE = /^([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Converts a UTC Date to IST calendar & minute-of-day parts.
 */
export function toIstParts(dateInput) {
  const d = dateInput instanceof Date ? dateInput : new Date(dateInput);
  if (Number.isNaN(d.getTime())) {
    throw httpError(400, 'VALIDATION_ERROR', 'Invalid date timestamp.');
  }
  const shifted = new Date(d.getTime() + IST_OFFSET_MS);
  const year = shifted.getUTCFullYear();
  const month = String(shifted.getUTCMonth() + 1).padStart(2, '0');
  const day = String(shifted.getUTCDate()).padStart(2, '0');
  const hour = shifted.getUTCHours();
  const minute = shifted.getUTCMinutes();
  const second = shifted.getUTCSeconds();

  return {
    dateStr: `${year}-${month}-${day}`,
    dayOfWeek: shifted.getUTCDay(), // 0 (Sun) .. 6 (Sat)
    minutesOfDay: hour * 60 + minute + second / 60,
    hour,
    minute,
  };
}

export function parseTimeToMinutes(timeStr) {
  const clean = String(timeStr || '').trim();
  const match = clean.match(TIME_RE);
  if (!match) return null;
  const h = Number.parseInt(match[1], 10);
  const m = Number.parseInt(match[2], 10);
  return h * 60 + m;
}

export function formatMinutesToTime(minutes) {
  const m = Math.max(0, Math.min(24 * 60 - 1, Math.floor(Number(minutes) || 0)));
  const hh = String(Math.floor(m / 60)).padStart(2, '0');
  const mm = String(m % 60).padStart(2, '0');
  return `${hh}:${mm}:00`;
}

export function isValidCalendarDateStr(rawDate) {
  const clean = String(rawDate || '').trim();
  if (!DATE_RE.test(clean)) return false;
  const parsed = new Date(`${clean}T00:00:00.000Z`);
  if (Number.isNaN(parsed.getTime())) return false;
  // Guard against JS Date silent overflow (e.g. 2026-02-31 -> 2026-03-03)
  return parsed.toISOString().slice(0, 10) === clean;
}

export function istDateMinutesToUtcDate(dateStr, minutes) {
  if (!isValidCalendarDateStr(dateStr)) {
    throw httpError(400, 'VALIDATION_ERROR', 'Date must be a valid calendar date in YYYY-MM-DD format.');
  }
  const [year, month, day] = dateStr.split('-').map((n) => Number.parseInt(n, 10));
  const hh = Math.floor(minutes / 60);
  const mm = minutes % 60;
  const utcMs = Date.UTC(year, month - 1, day, hh, mm, 0, 0) - IST_OFFSET_MS;
  return new Date(utcMs);
}

export function slotModalitySupportsServiceMode(slotModality, serviceMode) {
  const m = String(slotModality || '').trim().toLowerCase();
  const target = String(serviceMode || '').trim().toLowerCase();
  if (m === 'any') return true;
  if (m === target) return true;
  if (target === 'online' && (m === 'online_video' || m === 'online_chat_audio' || m === 'hybrid')) {
    return true;
  }
  if (target === 'offline' && (m === 'in_person' || m === 'hybrid')) {
    return true;
  }
  return false;
}

export function normalizeSlotDateStr(rawSpecificDate) {
  if (!rawSpecificDate) return null;
  if (rawSpecificDate instanceof Date) {
    return rawSpecificDate.toISOString().slice(0, 10);
  }
  return String(rawSpecificDate).slice(0, 10);
}

/**
 * Validates practitioner availability creation input.
 */
export function validateAvailabilitySlotInput(body = {}) {
  const fields = {};
  const hasDay = body.dayOfWeek !== undefined && body.dayOfWeek !== null && body.dayOfWeek !== '';
  const hasDate = Boolean(body.specificDate);

  if (hasDay === hasDate) {
    fields.schedule = 'Provide either dayOfWeek (0-6) OR specificDate (YYYY-MM-DD), not both.';
  }

  let dayOfWeek = null;
  if (hasDay) {
    const parsed = Number.parseInt(String(body.dayOfWeek), 10);
    if (Number.isNaN(parsed) || parsed < 0 || parsed > 6) {
      fields.dayOfWeek = 'dayOfWeek must be an integer between 0 (Sunday) and 6 (Saturday).';
    } else {
      dayOfWeek = parsed;
    }
  }

  let specificDate = null;
  if (hasDate) {
    const cleanDate = String(body.specificDate).trim();
    if (!isValidCalendarDateStr(cleanDate)) {
      fields.specificDate = 'specificDate must be a valid YYYY-MM-DD calendar date.';
    } else {
      specificDate = cleanDate;
    }
  }

  const startMin = parseTimeToMinutes(body.startTimeIst ?? body.startTime);
  const endMin = parseTimeToMinutes(body.endTimeIst ?? body.endTime);
  if (startMin === null) {
    fields.startTimeIst = 'startTimeIst must be in HH:MM (24-hour IST) format.';
  }
  if (endMin === null) {
    fields.endTimeIst = 'endTimeIst must be in HH:MM (24-hour IST) format.';
  }
  if (startMin !== null && endMin !== null && endMin <= startMin) {
    fields.endTimeIst = 'endTimeIst must be strictly later than startTimeIst.';
  }

  const durationMin = Number.parseInt(String(body.slotDurationMin ?? body.durationMin ?? 45), 10);
  if (!ALLOWED_SLOT_DURATIONS.has(durationMin)) {
    fields.slotDurationMin = 'slotDurationMin must be one of: 15, 30, 45, 60.';
  } else if (startMin !== null && endMin !== null && endMin - startMin < durationMin) {
    fields.endTimeIst = `Availability window must be at least ${durationMin} minutes long.`;
  }

  const modality = String(body.modality || 'any').trim().toLowerCase();
  if (!ALLOWED_SLOT_MODALITIES.has(modality)) {
    fields.modality = `modality must be one of: ${[...ALLOWED_SLOT_MODALITIES].join(', ')}.`;
  }

  const isBlocked = Boolean(body.isBlocked);
  const isActive = body.isActive === undefined ? true : Boolean(body.isActive);

  if (Object.keys(fields).length > 0) {
    throw httpError(400, 'VALIDATION_ERROR', 'Invalid availability slot configuration.', { fields });
  }

  return {
    dayOfWeek,
    specificDate,
    startTimeIst: formatMinutesToTime(startMin),
    endTimeIst: formatMinutesToTime(endMin),
    slotDurationMin: durationMin,
    modality,
    isBlocked,
    isActive,
    timezone: 'Asia/Kolkata',
  };
}

/**
 * Validates that a practitioner is available to accept a booking during [startDate, endDate]
 * in `serviceMode`, enforcing availability_mode, explicit availability slots, date overrides,
 * and blackout blocks.
 */
export function validatePractitionerAvailabilityForWindow({
  practitioner,
  slots = [],
  hasAnyConfiguredSlots = false,
  serviceMode,
  startDate,
  endDate,
  durationMin,
  requireExplicitSlots = false,
}) {
  const availabilityMode = String(practitioner?.availability_mode || 'scheduled_only').toLowerCase();

  if (availabilityMode === 'paused' || availabilityMode === 'full') {
    throw httpError(
      409,
      'PRACTITIONER_NOT_ACCEPTING_BOOKINGS',
      'Selected psychologist is currently not accepting new bookings.',
    );
  }

  if (availabilityMode === 'offline' && !hasAnyConfiguredSlots) {
    throw httpError(
      409,
      'PRACTITIONER_NOT_ACCEPTING_BOOKINGS',
      'Selected psychologist is currently offline and has no scheduled availability slots.',
    );
  }

  const startIst = toIstParts(startDate);
  // Subtract 1ms from endDate so a slot ending cleanly at 24:00/00:00 stays on the same IST date
  const endAdjusted = new Date(endDate.getTime() - 1);
  const endIst = toIstParts(endAdjusted);
  if (startIst.dateStr !== endIst.dateStr) {
    throw httpError(
      400,
      'VALIDATION_ERROR',
      'Consultation bookings cannot cross midnight (IST). Please select a slot within a single day.',
    );
  }

  const reqStartMin = startIst.minutesOfDay;
  const reqEndMin = reqStartMin + durationMin;

  if (!hasAnyConfiguredSlots) {
    if (requireExplicitSlots) {
      throw httpError(
        409,
        'PRACTITIONER_NO_AVAILABILITY_SLOTS',
        'Selected psychologist has not configured bookable availability slots yet.',
      );
    }
    return { matchedSlotId: null, validatedVia: 'availability_mode_default' };
  }

  const activeSlots = slots.filter((s) => s.is_active !== false);
  const matchingDateSlots = activeSlots.filter((s) => normalizeSlotDateStr(s.specific_date) === startIst.dateStr);
  const matchingDaySlots = activeSlots.filter(
    (s) => s.specific_date == null && Number(s.day_of_week) === startIst.dayOfWeek,
  );

  // Check blackout / blocked ranges first (date-specific or weekly blocks)
  const blockedWindows = [
    ...matchingDateSlots.filter((s) => Boolean(s.is_blocked)),
    ...matchingDaySlots.filter((s) => Boolean(s.is_blocked)),
  ];
  for (const blk of blockedWindows) {
    const bStart = parseTimeToMinutes(blk.start_time_ist);
    const bEnd = parseTimeToMinutes(blk.end_time_ist);
    if (bStart !== null && bEnd !== null && reqStartMin < bEnd && reqEndMin > bStart) {
      throw httpError(
        409,
        'PRACTITIONER_SLOT_BLOCKED',
        'The psychologist is unavailable during this blocked time window.',
      );
    }
  }

  const specificOpen = matchingDateSlots.filter((s) => !s.is_blocked);
  const recurringOpen = matchingDaySlots.filter((s) => !s.is_blocked);
  // Date-specific open slots override recurring weekly schedule for that date
  const effectiveOpen = specificOpen.length > 0 ? specificOpen : recurringOpen;

  const coveringWindows = effectiveOpen.filter((s) => {
    const sStart = parseTimeToMinutes(s.start_time_ist);
    const sEnd = parseTimeToMinutes(s.end_time_ist);
    if (sStart === null || sEnd === null) return false;
    return (
      reqStartMin >= sStart &&
      reqEndMin <= sEnd &&
      slotModalitySupportsServiceMode(s.modality, serviceMode)
    );
  });

  if (coveringWindows.length === 0) {
    throw httpError(
      409,
      'PRACTITIONER_UNAVAILABLE_AT_TIME',
      'The selected time is outside the psychologist\'s configured availability for this service mode.',
    );
  }

  const exactDurationMatch = coveringWindows.find(
    (s) => Number(s.slot_duration_min || 45) === Number(durationMin),
  );
  if (!exactDurationMatch) {
    const allowedDurations = [...new Set(coveringWindows.map((s) => Number(s.slot_duration_min || 45)))];
    throw httpError(
      400,
      'INVALID_SLOT_DURATION',
      `Selected availability window supports ${allowedDurations.join('/')} minute sessions.`,
      { details: { allowedDurations } },
    );
  }

  return {
    matchedSlotId: exactDurationMatch.id || null,
    validatedVia: specificOpen.length > 0 ? 'specific_date_slot' : 'recurring_weekly_slot',
  };
}

/**
 * Generates concrete bookable slots for an IST date, subtracting blocked ranges & active bookings.
 */
export function computeBookableSlotsForDate({
  dateStr,
  serviceMode = 'online',
  slots = [],
  bookedWindows = [],
  nowDate = new Date(),
}) {
  if (!isValidCalendarDateStr(dateStr)) {
    throw httpError(400, 'VALIDATION_ERROR', 'date must be a valid calendar date in YYYY-MM-DD format.');
  }

  const probeDate = istDateMinutesToUtcDate(dateStr, 12 * 60);
  const { dayOfWeek } = toIstParts(probeDate);
  const activeSlots = slots.filter((s) => s.is_active !== false);

  const dateSlots = activeSlots.filter((s) => normalizeSlotDateStr(s.specific_date) === dateStr);
  const daySlots = activeSlots.filter((s) => s.specific_date == null && Number(s.day_of_week) === dayOfWeek);

  const blocked = [
    ...dateSlots.filter((s) => Boolean(s.is_blocked)),
    ...daySlots.filter((s) => Boolean(s.is_blocked)),
  ].map((s) => ({
    startMin: parseTimeToMinutes(s.start_time_ist),
    endMin: parseTimeToMinutes(s.end_time_ist),
  }));

  const specificOpen = dateSlots.filter((s) => !s.is_blocked);
  const openWindows = (specificOpen.length > 0 ? specificOpen : daySlots.filter((s) => !s.is_blocked)).filter((s) =>
    slotModalitySupportsServiceMode(s.modality, serviceMode),
  );

  const nowMs = nowDate.getTime();
  const generated = [];
  const seenKeys = new Set();

  for (const win of openWindows) {
    const startMin = parseTimeToMinutes(win.start_time_ist);
    const endMin = parseTimeToMinutes(win.end_time_ist);
    const step = Number(win.slot_duration_min || 45);
    if (startMin === null || endMin === null || step <= 0) continue;

    for (let cursor = startMin; cursor + step <= endMin; cursor += step) {
      const slotEnd = cursor + step;
      const isBlocked = blocked.some(
        (b) => b.startMin !== null && b.endMin !== null && cursor < b.endMin && slotEnd > b.startMin,
      );
      if (isBlocked) continue;

      const startUtc = istDateMinutesToUtcDate(dateStr, cursor);
      const endUtc = istDateMinutesToUtcDate(dateStr, slotEnd);
      if (startUtc.getTime() <= nowMs) continue;

      const dedupeKey = `${startUtc.toISOString()}_${endUtc.toISOString()}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      const isBooked = bookedWindows.some((bw) => {
        const bStart = new Date(bw.scheduled_start_at).getTime();
        const bEnd = new Date(bw.scheduled_end_at).getTime();
        return bStart < endUtc.getTime() && bEnd > startUtc.getTime();
      });

      generated.push({
        startAt: startUtc.toISOString(),
        endAt: endUtc.toISOString(),
        startTimeIst: formatMinutesToTime(cursor).slice(0, 5),
        endTimeIst: formatMinutesToTime(slotEnd).slice(0, 5),
        durationMin: step,
        available: !isBooked,
      });
    }
  }

  generated.sort((a, b) => a.startAt.localeCompare(b.startAt));
  return generated;
}
