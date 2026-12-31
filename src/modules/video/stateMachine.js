// backend/src/modules/video/stateMachine.js
// Strict video session lifecycle state machine & transition validator.

import { httpError } from '../professionals/validators.js';

export const VIDEO_SESSION_STATUS = Object.freeze({
  CREATED: 'created',
  READY: 'ready',
  ACTIVE: 'active',
  ENDED: 'ended',
  EXPIRED: 'expired',
  CANCELLED: 'cancelled',
  FAILED: 'failed',
});

export const VIDEO_SESSION_STATUS_SET = new Set(Object.values(VIDEO_SESSION_STATUS));

export const TERMINAL_VIDEO_SESSION_STATUSES = new Set([
  VIDEO_SESSION_STATUS.ENDED,
  VIDEO_SESSION_STATUS.EXPIRED,
  VIDEO_SESSION_STATUS.CANCELLED,
]);

export const OPEN_VIDEO_SESSION_STATUSES = new Set([
  VIDEO_SESSION_STATUS.CREATED,
  VIDEO_SESSION_STATUS.READY,
  VIDEO_SESSION_STATUS.ACTIVE,
]);

export const VIDEO_SESSION_TRANSITIONS = Object.freeze({
  created: new Set(['ready', 'failed', 'cancelled', 'expired']),
  ready: new Set(['active', 'ended', 'expired', 'cancelled', 'failed']),
  active: new Set(['ended', 'expired', 'failed']),
  failed: new Set(['ready', 'cancelled', 'expired']),
  ended: new Set([]),
  expired: new Set([]),
  cancelled: new Set([]),
});

export const VIDEO_EVENT_TYPES = Object.freeze({
  SESSION_CREATED: 'session_created',
  PROVIDER_ROOM_PROVISIONED: 'provider_room_provisioned',
  PROVIDER_ERROR: 'provider_error',
  PARTICIPANT_AUTHORIZED: 'participant_authorized',
  PARTICIPANT_JOINED: 'participant_joined',
  PARTICIPANT_LEFT: 'participant_left',
  SESSION_STARTED: 'session_started',
  SESSION_ENDED: 'session_ended',
  SESSION_EXPIRED: 'session_expired',
  SESSION_CANCELLED: 'session_cancelled',
  SESSION_CLEANED_UP: 'session_cleaned_up',
  PROVIDER_ROOM_CLOSED: 'provider_room_closed',
  TOKEN_ISSUED: 'token_issued',
});

export function canTransitionVideoSession(fromStatus, toStatus) {
  if (!VIDEO_SESSION_STATUS_SET.has(fromStatus) || !VIDEO_SESSION_STATUS_SET.has(toStatus)) {
    return false;
  }
  return VIDEO_SESSION_TRANSITIONS[fromStatus].has(toStatus);
}

export function assertVideoSessionTransition(fromStatus, toStatus) {
  if (!canTransitionVideoSession(fromStatus, toStatus)) {
    throw httpError(
      409,
      'INVALID_VIDEO_SESSION_TRANSITION',
      `Video session cannot transition from "${fromStatus}" to "${toStatus}".`,
      { details: { fromStatus, toStatus } },
    );
  }
}
