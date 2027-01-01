// backend/src/services/storage/s3Storage.provider.js
// Cloudflare R2 (S3-compatible) storage. Same contract as localStorage.provider.js.
// Object keys are identical to local ("vault/<folder>/<file>"), and rows are saved with
// storage_provider='s3' (already allowed by the DB schema) — no migration needed.

import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

let s3SdkPromise = null;
function loadS3Sdk() {
  if (!s3SdkPromise) {
    s3SdkPromise = import('@aws-sdk/client-s3');
  }
  return s3SdkPromise;
}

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

function resolveR2Endpoint({ accountId, endpoint }) {
  const explicit = String(endpoint || '').trim();
  if (explicit) {
    const withProto = /^https?:\/\//i.test(explicit) ? explicit : `https://${explicit}`;
    return new URL(withProto).origin;
  }
  const raw = String(accountId || '').trim();
  if (!raw) {
    throw Object.assign(
      new Error('Cloudflare R2 storage misconfigured: R2_ACCOUNT_ID (or R2_ENDPOINT) is missing.'),
      { statusCode: 500, code: 'STORAGE_CONFIG_ERROR' },
    );
  }
  if (/^https?:\/\//i.test(raw) || raw.includes('.r2.cloudflarestorage.com')) {
    const withProto = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    return new URL(withProto).origin;
  }
  const cleanId = raw.replace(/^\/+|\/+$/g, '');
  return `https://${cleanId}.r2.cloudflarestorage.com`;
}

function isNotFoundError(err) {
  return (
    err?.name === 'NoSuchKey' ||
    err?.Code === 'NoSuchKey' ||
    err?.name === 'NotFound' ||
    err?.$metadata?.httpStatusCode === 404
  );
}

export function createS3StorageProvider({ accountId, endpoint, accessKeyId, secretAccessKey, bucket, incomingDir }) {
  const cleanBucket = String(bucket || '').trim();
  const cleanAccessKeyId = String(accessKeyId || '').trim();
  const cleanSecretAccessKey = String(secretAccessKey || '').trim();
  const resolvedEndpoint = resolveR2Endpoint({ accountId, endpoint });

  if (!cleanBucket || !cleanAccessKeyId || !cleanSecretAccessKey) {
    throw Object.assign(
      new Error('Cloudflare R2 storage misconfigured: R2_BUCKET, R2_ACCESS_KEY_ID, and R2_SECRET_ACCESS_KEY are required.'),
      { statusCode: 500, code: 'STORAGE_CONFIG_ERROR' },
    );
  }

  // forcePathStyle: true is REQUIRED for Cloudflare R2 so the SDK sends
  // https://<accountId>.r2.cloudflarestorage.com/<bucket>/<key> instead of
  // https://<bucket>.<accountId>.r2.cloudflarestorage.com/<key> (which fails R2 TLS).
  // Lazily instantiate S3Client on first storage operation so API cold starts don't
  // pay the ~500ms-5s AWS SDK parse cost before serving health & auth requests.
  let clientPromise = null;
  async function getClientAndSdk() {
    const sdk = await loadS3Sdk();
    if (!clientPromise) {
      clientPromise = Promise.resolve(
        new sdk.S3Client({
          region: 'auto',
          endpoint: resolvedEndpoint,
          forcePathStyle: true,
          credentials: { accessKeyId: cleanAccessKeyId, secretAccessKey: cleanSecretAccessKey },
          requestChecksumCalculation: 'WHEN_REQUIRED',
          responseChecksumValidation: 'WHEN_REQUIRED',
        }),
      );
    }
    const client = await clientPromise;
    return { client, sdk };
  }
  const stagingDir = incomingDir || path.join(os.tmpdir(), 'psycbridge-incoming');

  async function putObject(key, body, contentType, cacheControl) {
    const { client, sdk } = await getClientAndSdk();
    await client.send(
      new sdk.PutObjectCommand({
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
      const { client, sdk } = await getClientAndSdk();
      const res = await client.send(new sdk.GetObjectCommand({ Bucket: cleanBucket, Key: checkKey(key) }));
      return await res.Body.transformToString();
    } catch (err) {
      if (isNotFoundError(err)) return null;
      throw err;
    }
  }

  return {
    provider: 's3',
    bucket: cleanBucket,
    endpoint: resolvedEndpoint,
    incomingDir: stagingDir,

    async ensureBaseDirs() {
      await fsPromises.mkdir(stagingDir, { recursive: true });
    },

    async putFromLocalFile({ sourcePath, folderName, fileName, manifestEntry, preserveSource = false }) {
      const objectKey = `vault/${folderName}/${fileName}`;
      const body = await fsPromises.readFile(sourcePath);
      await putObject(objectKey, body, manifestEntry?.mimeType || 'application/octet-stream');
      if (!preserveSource) {
        await fsPromises.unlink(sourcePath).catch(() => {});
      }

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
        const { client, sdk } = await getClientAndSdk();
        const res = await client.send(new sdk.GetObjectCommand({ Bucket: cleanBucket, Key: checkKey(objectKey) }));
        return { stream: res.Body, sizeBytes: Number(res.ContentLength || 0) };
      } catch (err) {
        if (isNotFoundError(err)) throw notFound();
        throw err;
      }
    },

    async deleteObject(objectKey) {
      if (!objectKey) return;
      const { client, sdk } = await getClientAndSdk();
      await client.send(new sdk.DeleteObjectCommand({ Bucket: cleanBucket, Key: checkKey(objectKey) }));
    },

    async deletePractitionerFolder(folderName) {
      if (!folderName) return;
      const { client, sdk } = await getClientAndSdk();
      const prefix = `vault/${checkKey(folderName)}/`;
      let continuationToken = undefined;
      do {
        const list = await client.send(
          new sdk.ListObjectsV2Command({
            Bucket: cleanBucket,
            Prefix: prefix,
            ...(continuationToken ? { ContinuationToken: continuationToken } : {}),
          }),
        );
        for (const obj of list.Contents || []) {
          if (!obj?.Key) continue;
          await client.send(new sdk.DeleteObjectCommand({ Bucket: cleanBucket, Key: obj.Key }));
        }
        continuationToken = list.IsTruncated ? list.NextContinuationToken : undefined;
      } while (continuationToken);
    },
  };
}
