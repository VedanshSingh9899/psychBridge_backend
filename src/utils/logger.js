// src/utils/logger.js
// Centralized logger — services call this instead of console.log everywhere.
// Swap this out for Winston/Pino in production.

const logger = {
  info:  (msg) => console.log(`[INFO]  ${new Date().toISOString()} - ${msg}`),
  warn:  (msg) => console.warn(`[WARN]  ${new Date().toISOString()} - ${msg}`),
  error: (msg) => console.error(`[ERROR] ${new Date().toISOString()} - ${msg}`),
};

export default logger;