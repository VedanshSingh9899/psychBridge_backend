// backend/src/worker/workers/kycDocument.worker.js
// Processes staged KYC document uploads:
//   1. Verifies file size and real leading magic bytes (PDF / JPG / PNG only)
//   2. Computes SHA-256 checksum
//   3. Builds a clean folder named for the practitioner (<name-slug>_<short-id>)
//      and a safe unique filename (<name-slug>_<docKind>_<year>_<rand>.<ext>)
//   4. Moves file into the configured storage backend (local PC folder now, S3/GCS later)
//   5. Updates PostgreSQL `practitioner_documents` with the final storage address & checksum
//   6. Deletes temp incoming file (even on failure) and any previously replaced file

import fsPromises from 'node:fs/promises';
import env from '../../config/env.js';
import { getPool } from '../../core/pgManager.js';
import { createStorageProvider } from '../../services/storage/index.js';
import { sha256File } from '../../utils/crypto.js';
import {
  buildKycFileName,
  buildPractitionerFolderName,
  inspectMagicBytes,
  MAX_DOC_BYTES,
  MAX_SIGNATURE_BYTES,
} from '../../utils/fileSecurity.js';
import logger from '../../utils/logger.js';
import { BaseWorker } from '../base.js';
import { getSharedBullmqProducerConnection, registerBullmqClosable } from '../bullmqConnection.js';

export const KYC_QUEUE_NAME = 'kyc-documents';

async function safeUnlink(filePath) {
  if (!filePath) return;
  try {
    await fsPromises.unlink(filePath);
  } catch (err) {
    if (err.code !== 'ENOENT') logger.warn(`[kyc-worker] cleanup unlink failed: ${err.message}`);
  }
}

async function markRejected(pool, { documentId, practitionerId, reason }) {
  await pool.query(
    `UPDATE practitioner_documents
     SET processing_status = 'rejected_invalid_file',
         processing_error = $2,
         processed_at = now()
     WHERE id = $1`,
    [documentId, String(reason).slice(0, 250)],
  );
  await pool.query(
    `INSERT INTO audit_events (actor_account_id, actor_role, action, target_type, target_id, reason)
     VALUES ($1, 'system', 'KYC_DOCUMENT_REJECTED_FORMAT', 'practitioner_document', $2, $3)`,
    [practitionerId, documentId, String(reason).slice(0, 250)],
  );
  return { documentId, status: 'rejected_invalid_file', error: reason };
}

/**
 * Pure worker job processor — runs either inside the standalone BullMQ worker
 * process (`KYC_WORKER_MODE=queue`) OR inline right after upload (`KYC_WORKER_MODE=inline`).
 */
export async function processKycDocumentJob(jobData, deps = {}) {
  const pool = deps.pool || getPool();
  const storage = deps.storage || createStorageProvider(deps.config || env);
  const isFinalAttempt = deps.isFinalAttempt ?? true;
  const { documentId, practitionerId, docKind, incomingPath, replacedObjectKey = null } = jobData;
  let uploadedObjectKey = null;

  try {
    // Idempotency & deletion check: avoid reprocessing an already-stored or withdrawn/deleted document
    const existingRes = await pool.query(
      `SELECT id, practitioner_id, doc_kind, storage_object_key, original_filename, mime_type, processing_status
       FROM practitioner_documents
       WHERE id = $1 AND deleted_at IS NULL`,
      [documentId],
    );
    if (existingRes.rowCount === 0) {
      await safeUnlink(incomingPath);
      return { documentId, status: 'skipped_deleted', skipped: true };
    }
    if (existingRes.rows[0].processing_status === 'stored') {
      await safeUnlink(incomingPath);
      return { documentId, status: 'stored', skipped: true, document: existingRes.rows[0] };
    }

    await pool.query(
      `UPDATE practitioner_documents
       SET processing_status = 'processing', processing_error = NULL
       WHERE id = $1`,
      [documentId],
    );

    let stat;
    try {
      stat = await fsPromises.stat(incomingPath);
    } catch (statErr) {
      if (statErr?.code === 'ENOENT') {
        statErr.retryable = false;
      }
      throw statErr;
    }
    const maxBytes = docKind === 'signature' ? MAX_SIGNATURE_BYTES : MAX_DOC_BYTES;
    if (!stat.isFile() || stat.size <= 0) {
      await safeUnlink(incomingPath);
      return await markRejected(pool, { documentId, practitionerId, reason: 'Uploaded file is empty.' });
    }
    if (stat.size > maxBytes) {
      await safeUnlink(incomingPath);
      return await markRejected(pool, {
        documentId,
        practitionerId,
        reason: docKind === 'signature' ? 'Signature exceeds 2 MB limit.' : 'Document exceeds 5 MB limit.',
      });
    }

    // VibeSec: validate true binary signature (magic bytes), never trust Content-Type
    const detected = await inspectMagicBytes(incomingPath);
    if (!detected) {
      await safeUnlink(incomingPath);
      return await markRejected(pool, {
        documentId,
        practitionerId,
        reason: 'File content does not match an allowed PDF, JPG, or PNG signature.',
      });
    }
    if (docKind === 'signature' && detected.mime === 'application/pdf') {
      await safeUnlink(incomingPath);
      return await markRejected(pool, {
        documentId,
        practitionerId,
        reason: 'Digital signature must be a PNG or JPG image, not a PDF.',
      });
    }

    const checksum = await sha256File(incomingPath);

    // Fetch legal name to build clean, sanitized vault folder & filename
    const profRes = await pool.query(
      'SELECT full_legal_name FROM practitioner_profiles WHERE account_id = $1',
      [practitionerId],
    );
    const fullLegalName = profRes.rows[0]?.full_legal_name || 'practitioner';
    const folderName = buildPractitionerFolderName(fullLegalName, practitionerId);
    const fileName = buildKycFileName({ fullLegalName, docKind, ext: detected.ext });

    // Preserve staged incomingPath until PostgreSQL UPDATE commits so transient DB failures
    // can safely retry without losing the practitioner's uploaded file after orphan cleanup.
    const stored = await storage.putFromLocalFile({
      sourcePath: incomingPath,
      folderName,
      fileName,
      preserveSource: true,
      manifestEntry: {
        docId: documentId,
        docKind,
        mimeType: detected.mime,
        sizeBytes: stat.size,
        sha256: checksum,
      },
    });
    uploadedObjectKey = stored?.objectKey || null;

    const updated = await pool.query(
      `UPDATE practitioner_documents
       SET storage_provider   = $2,
           storage_bucket     = $3,
           storage_object_key = $4,
           mime_type          = $5,
           size_bytes         = $6,
           sha256_checksum    = $7,
           kms_key_id         = $8,
           processing_status  = 'stored',
           processing_error   = NULL,
           processed_at       = now()
       WHERE id = $1
       RETURNING id, doc_kind, storage_provider, storage_bucket, storage_object_key,
                 original_filename, mime_type, size_bytes, sha256_checksum,
                 processing_status, review_status, uploaded_at, processed_at`,
      [
        documentId,
        stored.provider,
        stored.bucket,
        stored.objectKey,
        detected.mime,
        stat.size,
        checksum,
        stored.kmsKeyId,
      ],
    );
    // DB commit succeeded — object is now referenced and staged temp file can be safely removed
    uploadedObjectKey = null;
    await safeUnlink(incomingPath);

    if (replacedObjectKey && replacedObjectKey !== stored.objectKey) {
      await storage.deleteObject(replacedObjectKey).catch((e) => {
        logger.warn(`[kyc-worker] failed deleting replaced file ${replacedObjectKey}: ${e.message}`);
      });
    }

    await pool.query(
      `INSERT INTO audit_events (actor_account_id, actor_role, action, target_type, target_id, metadata)
       VALUES ($1, 'system', 'KYC_DOCUMENT_STORED', 'practitioner_document', $2, $3::jsonb)`,
      [
        practitionerId,
        documentId,
        JSON.stringify({ docKind, provider: stored.provider, objectKey: stored.objectKey, sha256: checksum }),
      ],
    );

    return {
      documentId,
      status: 'stored',
      document: updated.rows[0],
    };
  } catch (err) {
    const errDetail = err?.code && !String(err.message || '').includes(String(err.code))
      ? `${err.code}: ${err.message || 'Processing failed'}`
      : String(err?.message || 'Processing failed');
    const terminalFailure = isFinalAttempt || err?.retryable === false;
    logger.error(
      `[kyc-worker] failed processing doc=${documentId} kind=${docKind} provider=${storage.provider} finalAttempt=${isFinalAttempt} terminal=${terminalFailure}: ${errDetail}`,
    );
    // If file upload succeeded before DB update failed, delete the orphaned vault/R2 object
    if (uploadedObjectKey && typeof storage.deleteObject === 'function') {
      await storage.deleteObject(uploadedObjectKey).catch((cleanErr) => {
        logger.warn(`[kyc-worker] orphan cleanup failed for ${uploadedObjectKey}: ${cleanErr.message}`);
      });
    }
    if (terminalFailure) {
      await safeUnlink(incomingPath);
      try {
        await pool.query(
          `UPDATE practitioner_documents
           SET processing_status = 'failed',
               processing_error = $2,
               processed_at = now()
           WHERE id = $1`,
          [documentId, errDetail.slice(0, 250)],
        );
      } catch {
        // ignore secondary DB failure
      }
    }
    throw err;
  }
}

let cachedQueue = null;
let inFlightQueuePromise = null;
async function getBullQueue(config = env) {
  if (cachedQueue) return cachedQueue;
  if (inFlightQueuePromise) return inFlightQueuePromise;
  inFlightQueuePromise = (async () => {
    const { Queue } = await import('bullmq');
    const connection = await getSharedBullmqProducerConnection(config);
    cachedQueue = registerBullmqClosable(new Queue(KYC_QUEUE_NAME, { connection }));
    return cachedQueue;
  })().finally(() => {
    inFlightQueuePromise = null;
  });
  return inFlightQueuePromise;
}

/**
 * Dispatches KYC file processing either immediately (`inline`, default for single-process
 * laptop runs) or asynchronously via BullMQ (`queue`, handled by `npm run worker`).
 */
export async function enqueueKycDocumentJob(jobData, { mode = env.KYC_WORKER_MODE, pool, storage, config = env } = {}) {
  if (mode === 'queue') {
    const queue = await getBullQueue(config);
    const job = await queue.add('process-kyc-doc', jobData, {
      attempts: 3,
      backoff: { type: 'exponential', delay: 2000 },
      removeOnComplete: { count: 100, age: 86400 },
      removeOnFail: { count: 200, age: 604800 },
    });
    return { mode: 'queue', jobId: String(job.id), status: 'queued' };
  }
  const result = await processKycDocumentJob(jobData, { pool, storage, config });
  return { mode: 'inline', ...result };
}

class KycDocumentWorker extends BaseWorker {
  constructor() {
    super({ name: 'kyc-document-worker', queueName: KYC_QUEUE_NAME, concurrency: 3 });
  }

  async processJob(job) {
    const maxAttempts = Number(job?.opts?.attempts || 1);
    const isFinalAttempt = Number(job?.attemptsMade || 0) + 1 >= maxAttempts;
    try {
      return await processKycDocumentJob(job.data, { isFinalAttempt });
    } catch (err) {
      if (err?.retryable === false) {
        try {
          const { UnrecoverableError } = await import('bullmq');
          const unrec = new UnrecoverableError(err.message);
          unrec.code = err.code;
          unrec.cause = err;
          throw unrec;
        } catch (wrapErr) {
          if (wrapErr?.name === 'UnrecoverableError') throw wrapErr;
        }
      }
      throw err;
    }
  }
}

export const kycDocumentWorkerDef = {
  name: 'kyc-document-worker',
  queueName: KYC_QUEUE_NAME,
  create: () => new KycDocumentWorker(),
};
