// src/controllers/avatar.controller.js
// Controllers should be THIN.

import * as avatarService from '../services/avatar.services.js';
import fs from 'fs';
import path from 'path';
import { Job, Queue } from 'bullmq';
import env from '../config/env.js';
import logger from '../utils/logger.js';
import { sendError } from '../utils/response.js';

let _avatarQueue = null;
function getAvatarQueue() {
  if (process.env.NODE_ENV === 'test') {
    if (!_avatarQueue) _avatarQueue = { name: 'avatar-processing-test' };
    return _avatarQueue;
  }
  if (!_avatarQueue) {
    try {
      _avatarQueue = new Queue('avatar-processing', { connection: { url: env.REDIS_URL } });
      _avatarQueue.on('error', (err) => logger.warn(`[avatar:controller] queue error: ${err.message}`));
    } catch (e) {
      logger.warn(`[avatar:controller] queue creation failed: ${e.message}`);
      return { name: 'unavailable' };
    }
  }
  return _avatarQueue;
}

export async function uploadAvatar(req, res) {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file provided' });
    }

    const { userId } = req.params;
    const jobId = await avatarService.queueAvatarUpload(
      userId,
      req.file.buffer,
      req.file.originalname
    );

    // 202 Accepted = "we got it, processing async"
    res.status(202).json({
      message: 'Upload accepted, processing in background',
      jobId,
      statusUrl: `/api/avatar/jobs/${jobId}/status`,
    });
  } catch (err) {
    if (err.statusCode) return sendError(res, err);
    // Handle redis unavailable
    if (/SERVICE_UNAVAILABLE|Redis|queue/i.test(err.message)) {
      return res.status(503).json({ success: false, error: { code: 'SERVICE_UNAVAILABLE', message: err.message } });
    }
    res.status(500).json({ error: err.message });
  }
}

export async function getAvatar(req, res) {
  logger.info("get avatar starts here")
  try {
    const baseUrl = `${req.protocol}://${req.get('host')}`;
    const result = await avatarService.getAvatarUrls(req.params.userId, baseUrl);
    if (!result) {
      return res.status(404).json({ error: 'No avatar found for this user' });
    }

    const avatarPath = path.resolve(process.cwd(), result.avatarPath, 'small.webp');

    if (!fs.existsSync(avatarPath)) {
      return res.status(404).json({ error: 'Avatar image file not found' });
    }

    res.setHeader('Content-Type', 'image/webp');
    res.setHeader('X-Avatar-Path', result.avatarPath);
    res.setHeader('X-Avatar-Updated-At', String(result.updatedAt));

    const avatarStream = fs.createReadStream(avatarPath);
    avatarStream.on('error', (streamError) => {
      logger.error(`Failed to stream avatar for user ${req.params.userId}: ${streamError.message}`);
      if (!res.headersSent) {
        res.status(500).json({ error: 'Failed to stream avatar' });
      } else {
        res.destroy(streamError);
      }
    });

    avatarStream.pipe(res);
  } catch (err) {
    if (err.statusCode) return sendError(res, err);
    res.status(500).json({ error: err.message });
  }
}

export async function deleteAvatar(req, res) {
  try {
    await avatarService.removeAvatar(req.params.userId);
    res.json({ message: 'Avatar deleted' });
  } catch (err) {
    if (err.statusCode) return sendError(res, err);
    res.status(500).json({ error: err.message });
  }
}

export async function getJobStatus(req, res) {
  try {
    const job = await Job.fromId(getAvatarQueue(), req.params.jobId);
    if (!job) return res.status(404).json({ error: 'Job not found' });

    res.json({
      jobId: job.id,
      state: await job.getState(),
      result: job.returnvalue,
      failReason: job.failedReason ?? null,
    });
  } catch (err) {
    if (err.statusCode) return sendError(res, err);
    // If redis unavailable, job status unavailable
    if (/ECONNREFUSED|ETIMEDOUT|Redis/i.test(err.message)) {
      return res.status(503).json({ success: false, error: { code: 'SERVICE_UNAVAILABLE', message: 'Job status temporarily unavailable' } });
    }
    res.status(500).json({ error: err.message });
  }
}
