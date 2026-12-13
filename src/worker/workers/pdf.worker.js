// src/worker/workers/pdf.worker.js
// Example future worker - PDF processing stub.
// Demonstrates extensibility: add file + one registration line.

import { BaseWorker } from '../base.js';
import logger from '../../utils/logger.js';

export class PdfWorker extends BaseWorker {
  constructor() {
    super({ name: 'pdf', queueName: 'pdf-processing', concurrency: 2 });
  }

  async processJob(job) {
    const { userId, filePath, operation } = job.data;
    logger.info(`[pdf] processing job ${job.id} for user ${userId} op=${operation}`);

    // Stub: simulate async work
    await new Promise((r) => setTimeout(r, 200));

    // In real implementation: use pdf-lib, sharp, etc.
    // Throw if needed to simulate failure handling
    // if (Math.random() < 0.1) throw new Error('Simulated pdf failure');

    logger.info(`[pdf] done job ${job.id}`);
    return { userId, operation, status: 'completed' };
  }
}

export const pdfWorkerDef = {
  name: 'pdf',
  queueName: 'pdf-processing',
  description: 'PDF generation / manipulation (stub)',
  create: () => new PdfWorker(),
};

export default pdfWorkerDef;
