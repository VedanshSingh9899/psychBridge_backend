// src/worker/avatar.worker.js
// Deprecated legacy entry - now forwards to central worker.js
// Kept for backward compatibility: `node src/worker/avatar.worker.js` still works
// but `npm run worker` should use `node src/worker/worker.js`

import logger from '../utils/logger.js';
logger.warn('[deprecated] src/worker/avatar.worker.js is deprecated - use src/worker/worker.js (central manager)');

// If run directly, start central manager which includes avatar worker
import { start } from './worker.js';

if (process.env.NODE_ENV !== 'test') {
  start().catch((err) => {
    logger.error(`[avatar.worker shim] startup failed: ${err.message}`);
    process.exit(1);
  });
}
