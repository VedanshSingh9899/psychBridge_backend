// backend/src/modules/video/providers/index.js
// Video provider factory / registry.
// Defaults to `placeholder`. Future external SDK providers register here.

import env from '../../../config/env.js';
import { assertValidVideoProvider, VideoProviderConfigurationError } from '../provider.interface.js';
import { createPlaceholderVideoProvider } from './placeholder.provider.js';

/**
 * Creates the configured VideoProviderAdapter.
 *
 * TODO (External Video Provider Integration):
 * When adding a real video SDK adapter (after reviewing its official documentation):
 *   1. Implement a subclass of `VideoProviderAdapter` in `./<provider>.provider.js`
 *   2. Register a factory entry below under `PROVIDER_FACTORIES`
 *   3. Validate required credentials from `config` and fail closed with `VideoProviderConfigurationError`
 */
const PROVIDER_FACTORIES = Object.freeze({
  placeholder: (config) => createPlaceholderVideoProvider(config),
});

export function createVideoProvider(config = env, deps = {}) {
  if (deps.provider) {
    return assertValidVideoProvider(deps.provider);
  }

  const requested = String(config.VIDEO_PROVIDER || 'placeholder').trim().toLowerCase();
  const factory = PROVIDER_FACTORIES[requested];
  if (!factory) {
    throw new VideoProviderConfigurationError(
      `Video provider "${requested}" is not implemented. Register an adapter in src/modules/video/providers/index.js or set VIDEO_PROVIDER=placeholder.`,
      { provider: requested },
    );
  }

  return assertValidVideoProvider(factory(config, deps));
}

export function listRegisteredVideoProviders() {
  return Object.keys(PROVIDER_FACTORIES);
}
