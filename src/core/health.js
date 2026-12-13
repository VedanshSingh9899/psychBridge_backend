// src/core/health.js
// Centralized dependency & worker health state.
// Single source of truth for Redis, Postgres, Worker socket and individual workers.
// No circular deps - pure state + EventEmitter.

import { EventEmitter } from 'node:events';
import logger from '../utils/logger.js';

export const STATUS = {
  CONNECTED: 'CONNECTED',
  DISCONNECTED: 'DISCONNECTED',
  CONNECTING: 'CONNECTING',
  RETRYING: 'RETRYING',
};

export const WORKER_STATUS = {
  INITIALIZING: 'INITIALIZING',
  READY: 'READY',
  STOPPED: 'STOPPED',
  ERROR: 'ERROR',
  UNAVAILABLE: 'UNAVAILABLE',
};

class HealthState extends EventEmitter {
  constructor() {
    super();
    this.redis = {
      status: STATUS.DISCONNECTED,
      lastError: null,
      retryCount: 0,
      lastTransition: Date.now(),
      nextRetryAt: null,
    };
    this.postgres = {
      status: STATUS.DISCONNECTED,
      lastError: null,
      retryCount: 0,
      lastTransition: Date.now(),
      nextRetryAt: null,
    };
    this.socket = {
      appConnected: false, // for worker perspective
      workerConnected: false, // for app perspective
      lastHeartbeat: null,
      lastDisconnect: null,
    };
    this.workers = new Map(); // name -> { status, lastError, restartCount, updatedAt }
  }

  _setStatus(target, status, extra = {}) {
    const prev = target.status;
    if (prev !== status) {
      target.status = status;
      target.lastTransition = Date.now();
      if (extra.lastError !== undefined) target.lastError = extra.lastError;
      if (extra.retryCount !== undefined) target.retryCount = extra.retryCount;
      if (extra.nextRetryAt !== undefined) target.nextRetryAt = extra.nextRetryAt;
      this.emit('change', this.snapshot());
      logger.info(`[health] ${prev} -> ${status} ${extra.lastError ? '| ' + extra.lastError : ''}`);
    } else {
      // still update ancillary fields
      if (extra.lastError !== undefined) target.lastError = extra.lastError;
      if (extra.retryCount !== undefined) target.retryCount = extra.retryCount;
      if (extra.nextRetryAt !== undefined) target.nextRetryAt = extra.nextRetryAt;
    }
  }

  // Redis
  setRedisStatus(status, extra) { this._setStatus(this.redis, status, extra); }
  isRedisAvailable() { return this.redis.status === STATUS.CONNECTED; }
  getRedisStatus() { return this.redis.status; }

  // Postgres
  setPostgresStatus(status, extra) { this._setStatus(this.postgres, status, extra); }
  isPostgresAvailable() { return this.postgres.status === STATUS.CONNECTED; }
  getPostgresStatus() { return this.postgres.status; }

  // Socket
  setSocketConnected(side, connected) {
    if (side === 'app') {
      this.socket.appConnected = connected;
    } else if (side === 'worker') {
      this.socket.workerConnected = connected;
    }
    if (connected) {
      this.socket.lastHeartbeat = Date.now();
      this.socket.lastDisconnect = null;
    } else {
      this.socket.lastDisconnect = Date.now();
    }
    this.emit('change', this.snapshot());
  }

  setHeartbeat(ts = Date.now()) {
    this.socket.lastHeartbeat = ts;
    this.emit('heartbeat', ts);
  }

  isWorkerConnected() {
    // From app perspective
    return this.socket.workerConnected;
  }

  isAppConnected() {
    return this.socket.appConnected;
  }

  // Workers
  setWorkerStatus(name, status, lastError = null) {
    const prev = this.workers.get(name);
    const normalizedError = lastError ? String(lastError).slice(0, 500) : null;
    // Deduplicate if status and error unchanged
    if (prev && prev.status === status && prev.lastError === normalizedError) {
      return;
    }
    this.workers.set(name, {
      status,
      lastError: normalizedError,
      updatedAt: Date.now(),
      restartCount: prev?.restartCount || 0,
    });
    this.emit('worker:status', { name, status, lastError });
    this.emit('change', this.snapshot());
    logger.info(`[health] worker ${name}: ${prev?.status || 'unknown'} -> ${status}`);
  }

  incrementWorkerRestarts(name) {
    const w = this.workers.get(name) || { status: WORKER_STATUS.UNAVAILABLE, restartCount: 0 };
    w.restartCount = (w.restartCount || 0) + 1;
    w.updatedAt = Date.now();
    this.workers.set(name, w);
    return w.restartCount;
  }

  resetWorkerRestarts(name) {
    const w = this.workers.get(name);
    if (w) w.restartCount = 0;
  }

  getWorkerStatus(name) { return this.workers.get(name) || null; }
  getAllWorkers() { return Object.fromEntries(this.workers.entries()); }

  snapshot() {
    return {
      redis: { ...this.redis },
      postgres: { ...this.postgres },
      socket: { ...this.socket },
      workers: Object.fromEntries(this.workers.entries()),
      timestamp: Date.now(),
    };
  }
}

const health = new HealthState();
export default health;
