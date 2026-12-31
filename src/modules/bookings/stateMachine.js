// backend/src/modules/bookings/stateMachine.js
// Canonical booking lifecycle state machine & role-scoped transition validation.

import { httpError } from '../professionals/validators.js';

export const BOOKING_STATUS = Object.freeze({
  PENDING_PAYMENT: 'pending_payment',
  REQUESTED: 'requested',
  CONFIRMED: 'confirmed',
  IN_PROGRESS: 'in_progress',
  COMPLETED: 'completed',
  CANCELLED_BY_SEEKER: 'cancelled_by_seeker',
  CANCELLED_BY_PRACTITIONER: 'cancelled_by_practitioner',
  NO_SHOW: 'no_show',
  EXPIRED: 'expired',
});

export const BOOKING_STATUS_SET = new Set(Object.values(BOOKING_STATUS));

export const ACTIVE_SLOT_BOOKING_STATUSES = Object.freeze([
  BOOKING_STATUS.PENDING_PAYMENT,
  BOOKING_STATUS.REQUESTED,
  BOOKING_STATUS.CONFIRMED,
  BOOKING_STATUS.IN_PROGRESS,
]);

export const ACTIVE_SLOT_BOOKING_STATUS_SET = new Set(ACTIVE_SLOT_BOOKING_STATUSES);

export const TERMINAL_BOOKING_STATUSES = new Set([
  BOOKING_STATUS.COMPLETED,
  BOOKING_STATUS.CANCELLED_BY_SEEKER,
  BOOKING_STATUS.CANCELLED_BY_PRACTITIONER,
  BOOKING_STATUS.NO_SHOW,
  BOOKING_STATUS.EXPIRED,
]);

export const EXPIRABLE_BOOKING_STATUSES = new Set([
  BOOKING_STATUS.PENDING_PAYMENT,
  BOOKING_STATUS.REQUESTED,
]);

export const BOOKING_TRANSITIONS = Object.freeze({
  pending_payment: new Set([
    BOOKING_STATUS.REQUESTED,
    BOOKING_STATUS.CONFIRMED,
    BOOKING_STATUS.CANCELLED_BY_SEEKER,
    BOOKING_STATUS.CANCELLED_BY_PRACTITIONER,
    BOOKING_STATUS.EXPIRED,
  ]),
  requested: new Set([
    BOOKING_STATUS.CONFIRMED,
    BOOKING_STATUS.CANCELLED_BY_SEEKER,
    BOOKING_STATUS.CANCELLED_BY_PRACTITIONER,
    BOOKING_STATUS.EXPIRED,
  ]),
  confirmed: new Set([
    BOOKING_STATUS.IN_PROGRESS,
    BOOKING_STATUS.COMPLETED,
    BOOKING_STATUS.CANCELLED_BY_SEEKER,
    BOOKING_STATUS.CANCELLED_BY_PRACTITIONER,
    BOOKING_STATUS.NO_SHOW,
  ]),
  in_progress: new Set([
    BOOKING_STATUS.COMPLETED,
    BOOKING_STATUS.NO_SHOW,
    BOOKING_STATUS.CANCELLED_BY_PRACTITIONER,
  ]),
  completed: new Set([]),
  cancelled_by_seeker: new Set([]),
  cancelled_by_practitioner: new Set([]),
  no_show: new Set([]),
  expired: new Set([]),
});

// Which actor roles may execute a transition into `toStatus`
const TARGET_ROLE_ALLOWLIST = Object.freeze({
  confirmed: new Set(['practitioner', 'system', 'worker', 'seeker']),
  in_progress: new Set(['practitioner', 'seeker', 'system', 'worker']),
  completed: new Set(['practitioner', 'system', 'worker']),
  cancelled_by_seeker: new Set(['seeker', 'system']),
  cancelled_by_practitioner: new Set(['practitioner', 'system']),
  no_show: new Set(['practitioner', 'system', 'worker']),
  expired: new Set(['system', 'worker']),
  requested: new Set(['seeker', 'system']),
});

export function canTransitionBooking(fromStatus, toStatus) {
  if (!BOOKING_STATUS_SET.has(fromStatus) || !BOOKING_STATUS_SET.has(toStatus)) {
    return false;
  }
  return BOOKING_TRANSITIONS[fromStatus].has(toStatus);
}

export function assertBookingTransition(fromStatus, toStatus, actorRole = 'system') {
  if (!canTransitionBooking(fromStatus, toStatus)) {
    throw httpError(
      409,
      'INVALID_BOOKING_TRANSITION',
      `Booking cannot transition from "${fromStatus}" to "${toStatus}".`,
      { details: { fromStatus, toStatus } },
    );
  }

  const allowedRoles = TARGET_ROLE_ALLOWLIST[toStatus];
  if (allowedRoles && actorRole && !allowedRoles.has(actorRole)) {
    throw httpError(
      403,
      'FORBIDDEN_BOOKING_TRANSITION',
      `Role "${actorRole}" is not permitted to transition booking to "${toStatus}".`,
      { details: { fromStatus, toStatus, actorRole } },
    );
  }
}
