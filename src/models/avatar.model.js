// src/models/avatar.model.js
// Models only talk to the DB. No business logic here.

import logger from '../utils/logger.js';
import { pool } from '../db/postgress.js';
import health from '../core/health.js';
import { isPostgresAvailable } from '../core/pgManager.js';

export async function upsertAvatar(userId,processedFiles, sideBySide) {
  logger.info(sideBySide[0].fileName + " in avatar.model.js");
  let fileName = sideBySide[0].fileName;
  let fileType = sideBySide[0].fileType;
  let filePath = sideBySide[0].filePath;
  let size = JSON.stringify(sideBySide[0].size);
  let fileDir = sideBySide[0].fileDir;
  
  try {
    const result = await pool.query(
      `INSERT INTO user_avatar (user_id, file_name, file_type, file_path, size, created_at)
       VALUES ($1, $2, $3, $4, $5, NOW())
       ON CONFLICT (user_id) DO UPDATE
         SET file_name = $2, file_type = $3, file_path = $4, size = $5, created_at = NOW()
       RETURNING *`,
      [userId, fileName, fileType, fileDir, size]
    );
    return result.rows[0];
  } catch (err) {
    const isConnError = /ECONNREFUSED|ETIMEDOUT|ENOTFOUND|timeout/i.test(err.message);
    if (isConnError && process.env.NODE_ENV !== 'test') {
      logger.warn(`[avatar.model] postgres unavailable during upsertAvatar: ${err.message}`);
      throw Object.assign(new Error('Database temporarily unavailable'), { statusCode: 503, code: 'SERVICE_UNAVAILABLE' });
    }
    throw err;
  }
}

export async function findAvatarByUserId(userId) {
  logger.info("finding avatar by userId starts here");
  try {
    const result = await pool.query(
      'SELECT * FROM user_avatar WHERE user_id = $1',
      [userId]
    );
    return result.rows[0] || null;
  } catch (err) {
    const isConnError = /ECONNREFUSED|ETIMEDOUT|ENOTFOUND|timeout/i.test(err.message);
    if (isConnError && process.env.NODE_ENV !== 'test') {
      logger.warn(`[avatar.model] postgres unavailable during findAvatar: ${err.message}`);
      throw Object.assign(new Error('Database temporarily unavailable'), { statusCode: 503, code: 'SERVICE_UNAVAILABLE' });
    }
    throw err;
  }
}

export async function deleteAvatar(userId) {
  try {
    await pool.query('DELETE FROM user_avatar WHERE user_id = $1', [userId]);
  } catch (err) {
    const isConnError = /ECONNREFUSED|ETIMEDOUT/i.test(err.message);
    if (isConnError && process.env.NODE_ENV !== 'test') {
      logger.warn(`[avatar.model] postgres unavailable during deleteAvatar: ${err.message}`);
      throw Object.assign(new Error('Database temporarily unavailable'), { statusCode: 503, code: 'SERVICE_UNAVAILABLE' });
    }
    throw err;
  }
}