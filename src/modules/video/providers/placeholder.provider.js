// backend/src/modules/video/providers/placeholder.provider.js
// Placeholder VideoProviderAdapter implementation.
//
// PURPOSE:
// Exercises the full PsycBridge video session lifecycle (provisioning, authorization,
// participant join grants, start/end tracking, expiration, cleanup, and failure handling)
// WITHOUT binding to any external video SDK or inventing third-party API contracts.
//
// All external SDK integration points are marked with explicit TODO comments.

import crypto from 'node:crypto';
import env from '../../../config/env.js';
import logger from '../../../utils/logger.js';
import { VideoProviderAdapter } from '../provider.interface.js';

export class PlaceholderVideoProvider extends VideoProviderAdapter {
  constructor(config = env) {
    super();
    this.config = config;
    this.providerName = 'placeholder';
  }

  getProviderName() {
    return this.providerName;
  }

  async createRoom({ bookingId, roomId, scheduledStartAt, scheduledEndAt, expiresAt, metadata = {} }) {
    // TODO (External Video Provider Integration):
    // Replace this placeholder with an authenticated API/SDK call to your chosen video provider:
    //   - Pass `roomId` as the external room name/unique key (idempotent on retries if provider supports it)
    //   - Set maxParticipants = 2 (1 seeker + 1 practitioner)
    //   - Configure room expiry (`expiresAt`) and empty-room auto-close per provider documentation
    //   - Disable cloud recording / transcription by default unless explicit clinical consent exists
    //   - Map provider HTTP/network timeouts & 5xx errors into `VideoProviderUnavailableError`
    const providerSessionId = `pb_placeholder_${crypto.randomBytes(10).toString('hex')}`;

    logger.info(
      `[video:placeholder] createRoom bookingId=${bookingId} roomId=${roomId} providerSessionId=${providerSessionId}`,
    );

    return {
      provider: this.providerName,
      providerSessionId,
      // TODO: Populate with provider's room URL if required by the chosen provider SDK.
      providerRoomUrl: null,
      providerMetadata: {
        placeholder: true,
        sdkIntegrated: false,
        roomId,
        bookingId,
        scheduledStartAt: scheduledStartAt ? new Date(scheduledStartAt).toISOString() : null,
        scheduledEndAt: scheduledEndAt ? new Date(scheduledEndAt).toISOString() : null,
        expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
        ...metadata,
      },
    };
  }

  async issueParticipantToken({ session, participant, ttlSec = 900 }) {
    // TODO (External Video Provider Integration):
    // Replace this placeholder with provider SDK token generation:
    //   - Mint a signed participant token scoped ONLY to `session.providerSessionId` / `session.roomId`
    //   - Set identity = participant.accountId, name = participant.displayName
    //   - Grant role-appropriate capabilities (practitioner moderator vs seeker participant)
    //   - Cap token expiry to min(ttlSec, remaining session lifetime)
    //   - NEVER log or persist raw signed media tokens in the database
    const nowMs = Date.now();
    const sessionExpiryMs = new Date(session.expiresAt).getTime();
    const effectiveTtlMs = Math.max(
      1000,
      Math.min(Number(ttlSec || 900) * 1000, Math.max(1000, sessionExpiryMs - nowMs)),
    );
    const tokenExpiresAt = new Date(nowMs + effectiveTtlMs).toISOString();
    const opaqueGrant = `pb_vtok_placeholder_${crypto.randomBytes(18).toString('base64url')}`;

    return {
      token: opaqueGrant,
      tokenType: 'placeholder_access_grant',
      expiresAt: tokenExpiresAt,
      providerMetadata: {
        placeholder: true,
        sdkIntegrated: false,
        provider: this.providerName,
        providerSessionId: session.providerSessionId || null,
        roomId: session.roomId,
        participantRole: participant.role,
        note: 'Placeholder grant only — replace with real video provider SDK participant token.',
      },
    };
  }

  async getRoomStatus({ providerSessionId, roomId }) {
    // TODO (External Video Provider Integration):
    // Query the provider's room status endpoint and return real room existence & active participant count.
    return {
      exists: Boolean(providerSessionId || roomId),
      active: false,
      participantCount: 0,
      providerMetadata: {
        placeholder: true,
        sdkIntegrated: false,
        providerSessionId: providerSessionId || null,
        roomId,
      },
    };
  }

  async endRoom({ providerSessionId, roomId, reason = 'session_ended' }) {
    // TODO (External Video Provider Integration):
    // Call the provider's end/close/delete room API to disconnect all active participants.
    // Must treat already-closed / 404 rooms as an idempotent success.
    logger.info(
      `[video:placeholder] endRoom roomId=${roomId} providerSessionId=${providerSessionId || 'none'} reason=${reason}`,
    );

    return {
      closed: true,
      closedAt: new Date().toISOString(),
      providerMetadata: {
        placeholder: true,
        sdkIntegrated: false,
        providerSessionId: providerSessionId || null,
        roomId,
        reason,
      },
    };
  }

  async cleanupRoom({ providerSessionId, roomId }) {
    // TODO (External Video Provider Integration):
    // Call provider cleanup/purge APIs if the provider retains room state, signaling channels,
    // or temporary artifacts after session termination. Must be idempotent across retries.
    logger.info(
      `[video:placeholder] cleanupRoom roomId=${roomId} providerSessionId=${providerSessionId || 'none'}`,
    );

    return {
      cleaned: true,
      cleanedAt: new Date().toISOString(),
      providerMetadata: {
        placeholder: true,
        sdkIntegrated: false,
        providerSessionId: providerSessionId || null,
        roomId,
      },
    };
  }

  async healthCheck() {
    // TODO (External Video Provider Integration):
    // Verify provider credentials and API reachability without creating a billable room.
    return {
      healthy: true,
      provider: this.providerName,
      mode: 'placeholder',
      details: {
        sdkIntegrated: false,
        note: 'Using placeholder video provider adapter; no external SDK connected.',
      },
    };
  }
}

export function createPlaceholderVideoProvider(config = env) {
  return new PlaceholderVideoProvider(config);
}
