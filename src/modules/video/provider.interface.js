// backend/src/modules/video/provider.interface.js
// Provider-agnostic video infrastructure contract for PsycBridge.
//
// IMPORTANT:
// No external video SDK is integrated here. To plug in a real provider
// (e.g., LiveKit, Daily, Agora, Twilio Video, 100ms):
//   1. Create a new adapter file under `src/modules/video/providers/<name>.provider.js`
//      implementing every method on `VideoProviderAdapter`.
//   2. Register it in `src/modules/video/providers/index.js`.
//   3. Configure `VIDEO_PROVIDER=<name>` and provider credentials in environment variables.

export class VideoProviderError extends Error {
  constructor(
    message,
    { code = 'VIDEO_PROVIDER_ERROR', statusCode = 502, retryable = true, provider = 'unknown', cause = null } = {},
  ) {
    super(message);
    this.name = 'VideoProviderError';
    this.code = code;
    this.statusCode = statusCode;
    this.retryable = Boolean(retryable);
    this.provider = provider;
    if (cause) this.cause = cause;
  }
}

export class VideoProviderUnavailableError extends VideoProviderError {
  constructor(message = 'Video provider is temporarily unavailable.', opts = {}) {
    super(message, {
      code: opts.code || 'VIDEO_PROVIDER_UNAVAILABLE',
      statusCode: opts.statusCode || 503,
      retryable: opts.retryable !== undefined ? opts.retryable : true,
      provider: opts.provider || 'unknown',
      cause: opts.cause || null,
    });
    this.name = 'VideoProviderUnavailableError';
  }
}

export class VideoProviderConfigurationError extends VideoProviderError {
  constructor(message = 'Video provider is not configured.', opts = {}) {
    super(message, {
      code: opts.code || 'VIDEO_PROVIDER_NOT_CONFIGURED',
      statusCode: opts.statusCode || 503,
      retryable: false,
      provider: opts.provider || 'unknown',
      cause: opts.cause || null,
    });
    this.name = 'VideoProviderConfigurationError';
  }
}

/**
 * Abstract base interface for all PsycBridge video session providers.
 *
 * TODO (External Provider Integration):
 * Consult your chosen video provider's official server-side REST / SDK documentation
 * before implementing each method below. Do NOT invent request/response schemas.
 */
export class VideoProviderAdapter {
  /**
   * @returns {string} Canonical provider identifier (e.g. 'placeholder', 'livekit', 'daily')
   */
  getProviderName() {
    throw new Error('VideoProviderAdapter.getProviderName() must be implemented');
  }

  /**
   * Provision a remote video room/session for a confirmed online booking.
   *
   * TODO (Provider SDK):
   * - Create room with unique roomId and max_participants = 2 (seeker + practitioner)
   * - Apply provider room expiration (`expiresAt`) and empty-room timeout per provider docs
   * - Enforce privacy/recording settings (telehealth DPDP/MHCA compliance: recording disabled by default)
   * - Return the provider's canonical session/room identifier and metadata
   *
   * @param {object} _params
   * @param {string} _params.bookingId
   * @param {string} _params.roomId
   * @param {Date|string} _params.scheduledStartAt
   * @param {Date|string} _params.scheduledEndAt
   * @param {Date|string} _params.expiresAt
   * @param {object} [_params.metadata]
   * @returns {Promise<{ provider: string, providerSessionId: string, providerRoomUrl: string|null, providerMetadata: object }>}
   */
  async createRoom(_params) {
    throw new Error('VideoProviderAdapter.createRoom() must be implemented');
  }

  /**
   * Mint a short-lived, participant-scoped access token for an authorized booking participant.
   *
   * TODO (Provider SDK):
   * - Sign a provider-specific participant token scoped ONLY to `session.providerSessionId` / `session.roomId`
   * - Bind participant identity (`participant.accountId`), role (`seeker` | `practitioner`), and displayName
   * - Restrict token TTL strictly to <= `min(tokenTtlSec, session.expiresAt - now)`
   * - Apply role grants (e.g., practitioner moderator permissions vs seeker standard media grants)
   *
   * @param {object} _params
   * @param {object} _params.session
   * @param {{ accountId: string, role: 'seeker'|'practitioner', displayName: string }} _params.participant
   * @param {number} [_params.ttlSec]
   * @returns {Promise<{ token: string, tokenType: string, expiresAt: string, providerMetadata: object }>}
   */
  async issueParticipantToken(_params) {
    throw new Error('VideoProviderAdapter.issueParticipantToken() must be implemented');
  }

  /**
   * Query remote provider room state (used for diagnostics / reconciliation).
   *
   * TODO (Provider SDK):
   * - Call provider room-inspection endpoint with `providerSessionId` / `roomId`
   * - Translate provider status & active participant count into the normalized contract
   *
   * @param {object} _params
   * @param {string|null} _params.providerSessionId
   * @param {string} _params.roomId
   * @returns {Promise<{ exists: boolean, active: boolean, participantCount: number, providerMetadata: object }>}
   */
  async getRoomStatus(_params) {
    throw new Error('VideoProviderAdapter.getRoomStatus() must be implemented');
  }

  /**
   * Actively close / terminate a remote room so participants are disconnected immediately.
   *
   * TODO (Provider SDK):
   * - Invoke provider delete/complete room endpoint
   * - Treat "room already closed / not found" as an idempotent success (`closed: true`)
   *
   * @param {object} _params
   * @param {string|null} _params.providerSessionId
   * @param {string} _params.roomId
   * @param {string} [_params.reason]
   * @returns {Promise<{ closed: boolean, closedAt: string, providerMetadata: object }>}
   */
  async endRoom(_params) {
    throw new Error('VideoProviderAdapter.endRoom() must be implemented');
  }

  /**
   * Clean up expired/ended provider-side room artifacts, temporary tokens, or media buffers.
   * Must be idempotent so BullMQ cleanup retries never fail on already-cleaned rooms.
   *
   * TODO (Provider SDK):
   * - Verify room termination and purge any temporary provider resources
   * - Return `{ cleaned: true }` idempotently when already removed
   *
   * @param {object} _params
   * @param {string|null} _params.providerSessionId
   * @param {string} _params.roomId
   * @returns {Promise<{ cleaned: boolean, cleanedAt: string, providerMetadata: object }>}
   */
  async cleanupRoom(_params) {
    throw new Error('VideoProviderAdapter.cleanupRoom() must be implemented');
  }

  /**
   * Lightweight provider readiness probe (must NOT create billable rooms).
   *
   * @returns {Promise<{ healthy: boolean, provider: string, mode: string, details: object }>}
   */
  async healthCheck() {
    throw new Error('VideoProviderAdapter.healthCheck() must be implemented');
  }
}

const REQUIRED_METHODS = [
  'getProviderName',
  'createRoom',
  'issueParticipantToken',
  'getRoomStatus',
  'endRoom',
  'cleanupRoom',
  'healthCheck',
];

export function assertValidVideoProvider(provider) {
  if (!provider || typeof provider !== 'object') {
    throw new VideoProviderConfigurationError('Video provider instance is required.');
  }
  for (const method of REQUIRED_METHODS) {
    if (typeof provider[method] !== 'function') {
      throw new VideoProviderConfigurationError(
        `Video provider adapter is missing required method "${method}()".`,
      );
    }
  }
  return provider;
}
