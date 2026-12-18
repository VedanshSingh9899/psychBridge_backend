// backend/src/modules/oauth/providers/index.js
// Pluggable OAuth provider registry. New providers can be registered here
// without changing routes or frontend code.

import env from '../../../config/env.js';
import { httpError } from '../../professionals/validators.js';
import { createGoogleProvider } from './google.js';

export function createOAuthProviderRegistry({ config = env, fetchImpl = globalThis.fetch } = {}) {
  const providers = new Map([
    ['google', createGoogleProvider({ config, fetchImpl })],
  ]);

  function getProvider(rawName) {
    const key = String(rawName || '').trim().toLowerCase();
    const provider = providers.get(key);
    if (!provider) {
      throw httpError(404, 'OAUTH_PROVIDER_UNSUPPORTED', `OAuth provider '${key || 'unknown'}' is not supported.`);
    }
    return provider;
  }

  function listProviders() {
    return Array.from(providers.values()).map((p) => p.getStatus());
  }

  return {
    getProvider,
    listProviders,
  };
}
