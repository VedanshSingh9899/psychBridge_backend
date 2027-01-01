// src/worker/base.js
// Base interface for isolated workers. Each worker owns its BullMQ Worker/Queue.

import logger from '../utils/logger.js';
import health, { WORKER_STATUS } from '../core/health.js';

export class BaseWorker {
  constructor({ name, queueName, concurrency = 3 }) {
    if (!name) throw new Error('BaseWorker requires name');
    this.name = name;
    this.queueName = queueName;
    this.concurrency = concurrency;
    this.worker = null; // BullMQ Worker instance
    this.status = WORKER_STATUS.INITIALIZING;
    this.startTime = null;
    this.restartCount = 0;
  }

  // To be implemented by subclass
  async processJob(job) {
    throw new Error(`processJob not implemented for ${this.name}`);
  }

  async start(connection, workerOpts = {}) {
    const { Worker } = await import('bullmq');
    this.worker = new Worker(
      this.queueName,
      async (job) => {
        if (job.name !== 'lifecycle-sweep') {
          logger.info(`[${this.name}] processing job ${job.id} (${job.name || 'default'})`);
        }
        const result = await this.processJob(job);
        return result;
      },
      {
        connection,
        concurrency: this.concurrency,
        ...workerOpts,
      }
    );

    this.worker.on('completed', (job) => {
      if (job?.name !== 'lifecycle-sweep') {
        logger.info(`[${this.name}] job ${job.id} completed`);
      }
      health.setWorkerStatus(this.name, WORKER_STATUS.READY);
    });

    this.worker.on('failed', (job, err) => {
      logger.error(`[${this.name}] job ${job?.id} failed: ${err.message}`);
      // Don't mark worker as ERROR for single job failure - only for worker crash
      this.onJobFailed?.(job, err);
    });

    this.worker.on('error', (err) => {
      logger.error(`[${this.name}] worker error: ${err.message}`);
      health.setWorkerStatus(this.name, WORKER_STATUS.ERROR, err.message);
      this.onWorkerError?.(err);
    });

    // BullMQ emits 'closed' on shutdown
    this.worker.on('closed', () => {
      logger.info(`[${this.name}] worker closed`);
    });

    this.status = WORKER_STATUS.READY;
    this.startTime = Date.now();
    health.setWorkerStatus(this.name, WORKER_STATUS.READY);
    logger.info(`[${this.name}] worker started (queue: ${this.queueName}, concurrency: ${this.concurrency})`);
    return this.worker;
  }

  async stop() {
    if (this.worker) {
      try {
        await this.worker.close();
        logger.info(`[${this.name}] worker stopped`);
      } catch (e) {
        logger.warn(`[${this.name}] stop error: ${e.message}`);
      }
      this.worker = null;
    }
    this.status = WORKER_STATUS.STOPPED;
    health.setWorkerStatus(this.name, WORKER_STATUS.STOPPED);
  }

  getStatus() {
    return {
      name: this.name,
      status: health.getWorkerStatus(this.name)?.status || this.status,
      queue: this.queueName,
      concurrency: this.concurrency,
      uptime: this.startTime ? Date.now() - this.startTime : 0,
    };
  }
}
