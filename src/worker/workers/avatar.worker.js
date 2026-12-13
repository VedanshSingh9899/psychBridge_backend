// src/worker/workers/avatar.worker.js
// Individual avatar worker - implements sharp resizing.
// Factory pattern for registration with central worker.js

import { BaseWorker } from '../base.js';
import sharp from 'sharp';
import fs from 'fs';
import path from 'path';
import logger from '../../utils/logger.js';
import { saveProcessedAvatar } from '../../services/avatar.services.js';

const SIZES = {
  thumbnail: { width: 40, height: 40 },
  small: { width: 150, height: 150 },
  medium: { width: 400, height: 400 },
  large: { width: 800, height: 800 },
};

export class AvatarWorker extends BaseWorker {
  constructor() {
    super({ name: 'avatar', queueName: 'avatar-processing', concurrency: 3 });
  }

  async processJob(job) {
    const { userId, rawPath } = job.data;
    const filePath = path.resolve(rawPath);

    logger.info(`[avatar] processing user ${userId} job ${job.id}`);
    logger.info(`[avatar] rawPath: ${rawPath} resolved: ${filePath}`);

    if (!fs.existsSync(filePath)) {
      throw new Error(`Raw file missing: ${filePath}`);
    }

    const rawBuffer = fs.readFileSync(filePath);
    const outputDir = path.join('src', 'storage', 'processed', userId);
    fs.mkdirSync(outputDir, { recursive: true });

    const processedFiles = [];
    const sideBySide = [];

    for (const [sizeName, dims] of Object.entries(SIZES)) {
      const outputPath = path.join(outputDir, `${sizeName}.webp`);
      logger.info(`[avatar] resizing ${sizeName} -> ${outputPath}`);

      const fileName = `${sizeName}.webp`;
      const fileType = 'image/webp';
      const fileDir = outputDir;
      const size = dims;

      await sharp(rawBuffer)
        .resize(dims.width, dims.height, { fit: 'cover', position: 'centre' })
        .webp({ quality: 85 })
        .withMetadata(false)
        .toFile(outputPath);

      processedFiles.push({ sizeName, outputPath, ...dims });
      sideBySide.push({ fileName, fileType, filePath: outputPath, fileDir, size });
    }

    logger.info(`[avatar] saving to DB for ${userId}`);
    await saveProcessedAvatar(userId, processedFiles, sideBySide);

    try {
      fs.unlinkSync(filePath);
    } catch (e) {
      logger.warn(`[avatar] cleanup failed for ${filePath}: ${e.message}`);
    }

    logger.info(`[avatar] done user ${userId}`);
    return { userId, sizes: processedFiles.map((f) => f.sizeName) };
  }
}

// Registration definition for central worker.js
export const avatarWorkerDef = {
  name: 'avatar',
  queueName: 'avatar-processing',
  description: 'Resizes avatars to 4 WebP sizes',
  create: () => new AvatarWorker(),
};

export default avatarWorkerDef;
