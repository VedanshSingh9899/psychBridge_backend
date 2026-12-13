// src/services/avatar.services.js
// Services contain the actual business logic.
// They call models for DB access and utils for helpers (logger, mailer etc).

import { Queue } from 'bullmq';
import { v4 as uuidv4 } from 'uuid';
import fs from 'fs';
import path from 'path';
import env from '../config/env.js';
import { upsertAvatar, findAvatarByUserId, deleteAvatar } from '../models/avatar.model.js';
import logger from '../utils/logger.js';
import { isRedisAvailable } from '../core/redisManager.js';
import health from '../core/health.js';
import { authError } from '../utils/validator.js';

// BullMQ queue - lazy creation to avoid Redis connection during import (test env may be set after imports)
// Now also respects centralized health - won't create new Queue if Redis unavailable to avoid connection spam.
let _avatarQueue = null;
let _queueCreationFailedAt = 0;

function getAvatarQueue() {
  if (process.env.NODE_ENV === 'test') {
    if (!_avatarQueue) _avatarQueue = { add: async () => ({ id: 'test-job-id' }) };
    return _avatarQueue;
  }

  // If Redis is known to be unavailable, don't create queue (prevents connection spam per request)
  if (!isRedisAvailable() || health.getRedisStatus() !== 'CONNECTED') {
    // Rate-limit log
    const now = Date.now();
    if (now - _queueCreationFailedAt > 10000) {
      logger.warn(`[avatar] Redis unavailable (${health.getRedisStatus()}), queue not created`);
      _queueCreationFailedAt = now;
    }
    return null;
  }

  if (!_avatarQueue) {
    try {
      _avatarQueue = new Queue('avatar-processing', { connection: { url: env.REDIS_URL } });
      // Handle queue error to mark redis unavailable without crashing
      _avatarQueue.on('error', (err) => {
        logger.error(`[avatar] queue error: ${err.message}`);
      });
    } catch (err) {
      logger.error(`[avatar] queue creation failed: ${err.message}`);
      return null;
    }
  }
  return _avatarQueue;
}

// For testing: allow injecting mock queue
export function __setAvatarQueue(mock) {
  _avatarQueue = mock;
}

const BASE_STORAGE = 'src/storage';

/**
 * Accepts the raw file buffer from multer, saves it to disk,
 * then pushes a job to the Redis queue for async processing.
 * Returns immediately — caller does not wait for image processing.
 * If Redis is down, fails gracefully (503) without triggering reconnect storm.
 */
export async function queueAvatarUpload(userId, fileBuffer, originalName) {
  const rawDir = path.join(BASE_STORAGE, 'raw');
  fs.mkdirSync(rawDir, { recursive: true });

  const ext = path.extname(originalName);
  const rawFilename = `${uuidv4()}-${userId}${ext}`;
  const rawPath = path.join(rawDir, rawFilename);

  fs.writeFileSync(rawPath, fileBuffer);

  const queue = getAvatarQueue();
  if (!queue) {
    // Clean up raw file since we can't queue
    try { fs.unlinkSync(rawPath); } catch {}
    throw authError(503, 'SERVICE_UNAVAILABLE', 'Avatar processing temporarily unavailable (Redis not connected). Please try again shortly.');
  }

  try {
    const job = await queue.add('process-avatar', {
      userId,
      rawPath,
      originalName,
    }, {
      attempts: 3,
      backoff: { type: 'exponential', delay: 2000 },
      removeOnComplete: 100,
      removeOnFail: 50,
    });
    logger.info(`Avatar upload queued for user ${userId}, jobId: ${job.id}`);
    return job.id;
  } catch (err) {
    // Cleanup on queue failure
    try { fs.unlinkSync(rawPath); } catch {}
    // Classify error - if redis related, mark as 503
    const isRedisError = /redis|ECONNREFUSED|ETIMEDOUT|queue/i.test(err.message);
    if (isRedisError) {
      throw authError(503, 'SERVICE_UNAVAILABLE', 'Failed to queue avatar job (service temporarily unavailable)');
    }
    throw authError(500, 'QUEUE_FAILED', err.message);
  }
}

/**
 * Fetches avatar metadata from DB and builds full URLs for each size.
 */
export async function getAvatarUrls(userId, baseUrl) {
  logger.info("getting avatar url starts here")
  const record = await findAvatarByUserId(userId);
  if (!record){
    return null;
  } 
  let avatarPath = (record.file_path);
  return {avatarPath, updatedAt: record.created_at };
}

/**
 * Called by the worker after processing is done.
 * Saves the final variant paths to DB.
 */
export async function saveProcessedAvatar(userId, processedFiles, sideBySide) {

  logger.info(JSON.stringify(processedFiles) + " in avatar.services.js");
  const sizes = Object.fromEntries(
    processedFiles.map((f) => [f.sizeName, f.outputPath])
  );

  logger.info(JSON.stringify(sideBySide) + " in avatar.services.js");
  logger.info(`${sideBySide[0].fileName} ` + ` ${sideBySide[0].fileType} ` + ` ${sideBySide[0].fileDir} ` + JSON.stringify(sideBySide[0].size) + " in avatar.services.js");
  return upsertAvatar(userId, processedFiles, sideBySide);
}

export async function removeAvatar(userId) {
  const dir = path.join(BASE_STORAGE, 'processed', userId);
  if (fs.existsSync(dir)) {
    fs.rmSync(dir, { recursive: true });
  }
  await deleteAvatar(userId);
  logger.info(`Avatar deleted for user ${userId}`);
}

export async function getQueueHealth() {
  const queue = getAvatarQueue();
  return {
    available: !!queue && isRedisAvailable(),
    redisStatus: health.getRedisStatus(),
    workerConnected: health.isWorkerConnected(),
  };
}
