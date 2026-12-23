// backend/src/services/storage/s3Storage.provider.js
// Cloudflare R2 (S3-compatible) storage. Same contract as localStorage.provider.js.
// Object keys are identical to local ("vault/<folder>/<file>"), and rows are saved with
// storage_provider='s3' (already allowed by the DB schema) — no migration needed.

import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';

function notFound() {
  return Object.assign(new Error('Stored document not found'), { statusCode: 404, code: 'FILE_NOT_FOUND' });
}

function checkKey(key) {
  const k = String(key || '');
  if (!k || k.includes('\0') || k.split('/').some((p) => p === '..')) {
    throw Object.assign(new Error('Path traversal blocked'), { statusCode: 403, code: 'PATH_TRAVERSAL_BLOCKED' });
  }
  return k.replace(/^\/+/, '');
}

export function createS3StorageProvider({ accountId, accessKeyId, secretAccessKey, bucket, incomingDir }) {
  const client = new S3Client({
    region: 'auto',
    endpoint: `https://${accountId}.r2.cloudflarestorage.com`,
    credentials: { accessKeyId, secretAccessKey },
    requestChecksumCalculation: 'WHEN_REQUIRED',
    responseChecksumValidation: 'WHEN_REQUIRED',
  });
  const stagingDir = incomingDir || path.join(os.tmpdir(), 'psycbridge-incoming');

  async function putObject(key, body, contentType, cacheControl) {
    await client.send(
      new PutObjectCommand({
        Bucket: cleanBucket,
        Key: checkKey(key),
        Body: body,
        ContentType: contentType,
        ...(cacheControl ? { CacheControl: cacheControl } : {}),
      }),
    );
  }

  async function getText(key) {
    try {
      const res = await client.send(new GetObjectCommand({ Bucket: bucket, Key: checkKey(key) }));
      return await res.Body.transformToString();
    } catch (err) {
      if (err.name === 'NoSuchKey') return null;
      throw err;
    }
  }

  return {
    provider: 's3',
    bucket,
    incomingDir: stagingDir,

    async ensureBaseDirs() {
      await fsPromises.mkdir(stagingDir, { recursive: true });
    },

    async putFromLocalFile({ sourcePath, folderName, fileName, manifestEntry }) {
      const objectKey = `vault/${folderName}/${fileName}`;
      const body = await fsPromises.readFile(sourcePath);
      await putObject(objectKey, body, manifestEntry?.mimeType || 'application/octet-stream');
      await fsPromises.unlink(sourcePath).catch(() => {});

      if (manifestEntry) {
        const manifestKey = `vault/${folderName}/_manifest.json`;
        let manifest = { folder: folderName, documents: {} };
        try {
          const raw = await getText(manifestKey);
          if (raw) manifest = JSON.parse(raw);
        } catch {
          // start fresh
        }
        manifest.updatedAt = new Date().toISOString();
        manifest.documents = manifest.documents || {};
        manifest.documents[manifestEntry.docKind] = {
          docId: manifestEntry.docId,
          fileName,
          objectKey,
          mimeType: manifestEntry.mimeType,
          sizeBytes: manifestEntry.sizeBytes,
          sha256: manifestEntry.sha256,
          storedAt: new Date().toISOString(),
        };
        await putObject(manifestKey, JSON.stringify(manifest, null, 2), 'application/json');
      }

      return { provider: 's3', bucket: cleanBucket, objectKey, kmsKeyId: null };
    },

    async putBuffer({ objectKey, buffer, contentType = 'application/octet-stream', cacheControl }) {
      const cleanKey = checkKey(objectKey);
      await putObject(cleanKey, buffer, contentType, cacheControl);
      return { provider: 's3', bucket: cleanBucket, objectKey: cleanKey, kmsKeyId: null };
    },

    async writeFolderSummary({ folderName, summary }) {
      const key = `vault/${folderName}/application_summary.json`;
      await putObject(key, JSON.stringify(summary, null, 2), 'application/json');
      return key;
    },

    async getReadStream(objectKey) {
      try {
        const res = await client.send(new GetObjectCommand({ Bucket: bucket, Key: checkKey(objectKey) }));
        return { stream: res.Body, sizeBytes: Number(res.ContentLength || 0) };
      } catch (err) {
        if (err.name === 'NoSuchKey') throw notFound();
        throw err;
      }
    },

    async deleteObject(objectKey) {
      if (!objectKey) return;
      await client.send(new DeleteObjectCommand({ Bucket: bucket, Key: checkKey(objectKey) }));
    },

    async deletePractitionerFolder(folderName) {
      if (!folderName) return;
      const prefix = `vault/${checkKey(folderName)}/`;
      const list = await client.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: prefix }));
      for (const obj of list.Contents || []) {
        await client.send(new DeleteObjectCommand({ Bucket: bucket, Key: obj.Key }));
      }
    },
  };
}
