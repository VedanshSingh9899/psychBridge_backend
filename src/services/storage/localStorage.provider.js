// backend/src/services/storage/localStorage.provider.js
// Stores practitioner KYC documents locally on this machine outside any static webroot.
// Folder layout:
//   <rootDir>/
//     incoming/                              (temporary staging uploaded by multer)
//     vault/
//       <name-slug>_<short-uuid>/            (one private folder per practitioner)
//         <name-slug>_govt_id_2026_<hex>.pdf
//         <name-slug>_license_2026_<hex>.pdf
//         _manifest.json                     (index of stored files + SHA-256 checksums)
//
// Only the relative POSIX `objectKey` ("vault/<folder>/<file>") is saved in PostgreSQL,
// so migrating the vault to another drive or cloud bucket requires zero row rewrites.

import crypto from 'node:crypto';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { safeJoin } from '../../utils/fileSecurity.js';

export function createLocalStorageProvider({ rootDir, bucketName = 'local-kyc-vault' }) {
  const baseDir = path.resolve(rootDir);
  const incomingDir = path.join(baseDir, 'incoming');
  const vaultDir = path.join(baseDir, 'vault');

  async function ensureBaseDirs() {
    await fsPromises.mkdir(incomingDir, { recursive: true });
    await fsPromises.mkdir(vaultDir, { recursive: true });
  }

  /**
   * Moves (or copies when `preserveSource` is true so callers can defer unlink until DB commit)
   * a validated file into the practitioner's private named folder under `<rootDir>/vault/`.
   */
  async function putFromLocalFile({ sourcePath, folderName, fileName, manifestEntry, preserveSource = false }) {
    await ensureBaseDirs();
    const targetFolder = safeJoin(vaultDir, folderName);
    await fsPromises.mkdir(targetFolder, { recursive: true });

    const targetPath = safeJoin(targetFolder, fileName);
    if (preserveSource) {
      await fsPromises.copyFile(sourcePath, targetPath);
    } else {
      try {
        await fsPromises.rename(sourcePath, targetPath);
      } catch (err) {
        // Handle cross-device rename (EXDEV on Windows/Docker bind mounts)
        if (err.code === 'EXDEV') {
          await fsPromises.copyFile(sourcePath, targetPath);
          await fsPromises.unlink(sourcePath);
        } else {
          throw err;
        }
      }
    }

    const objectKey = `vault/${folderName}/${fileName}`;

    if (manifestEntry) {
      const manifestPath = safeJoin(targetFolder, '_manifest.json');
      let manifest = { folder: folderName, updatedAt: new Date().toISOString(), documents: {} };
      try {
        const raw = await fsPromises.readFile(manifestPath, 'utf8');
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') manifest = parsed;
      } catch {
        // First document for this practitioner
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
      const tmpManifestPath = safeJoin(targetFolder, `_manifest.${crypto.randomBytes(4).toString('hex')}.tmp`);
      await fsPromises.writeFile(tmpManifestPath, JSON.stringify(manifest, null, 2), 'utf8');
      try {
        await fsPromises.rename(tmpManifestPath, manifestPath);
      } catch (renameErr) {
        await fsPromises.unlink(tmpManifestPath).catch(() => {});
        throw renameErr;
      }
    }

    return {
      provider: 'local',
      bucket: bucketName,
      objectKey,
      kmsKeyId: null,
      absolutePath: targetPath,
    };
  }

  async function putBuffer({ objectKey, buffer }) {
    await ensureBaseDirs();
    const cleanKey = String(objectKey || '').replace(/^\/+/, '');
    const targetPath = safeJoin(baseDir, cleanKey);
    await fsPromises.mkdir(path.dirname(targetPath), { recursive: true });
    await fsPromises.writeFile(targetPath, buffer);
    return {
      provider: 'local',
      bucket: bucketName,
      objectKey: cleanKey,
      kmsKeyId: null,
      absolutePath: targetPath,
    };
  }

  /**
   * Writes or refreshes a practitioner summary receipt file inside their folder
   * (called on final submission — stores NO raw secrets or passwords).
   */
  async function writeFolderSummary({ folderName, summary }) {
    await ensureBaseDirs();
    const targetFolder = safeJoin(vaultDir, folderName);
    await fsPromises.mkdir(targetFolder, { recursive: true });
    const summaryPath = safeJoin(targetFolder, 'application_summary.json');
    await fsPromises.writeFile(summaryPath, JSON.stringify(summary, null, 2), 'utf8');
    return `vault/${folderName}/application_summary.json`;
  }

  async function getReadStream(objectKey) {
    const abs = safeJoin(baseDir, objectKey);
    let stat;
    try {
      stat = await fsPromises.stat(abs);
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
        throw Object.assign(new Error('Stored document not found'), { statusCode: 404, code: 'FILE_NOT_FOUND' });
      }
      throw err;
    }
    if (!stat.isFile()) {
      throw Object.assign(new Error('Stored document not found'), { statusCode: 404, code: 'FILE_NOT_FOUND' });
    }
    return { stream: fs.createReadStream(abs), sizeBytes: stat.size };
  }

  async function deleteObject(objectKey) {
    if (!objectKey) return;
    try {
      const abs = safeJoin(baseDir, objectKey);
      await fsPromises.unlink(abs);
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
  }

  async function deletePractitionerFolder(folderName) {
    if (!folderName) return;
    const abs = safeJoin(vaultDir, folderName);
    await fsPromises.rm(abs, { recursive: true, force: true });
  }

  return {
    provider: 'local',
    bucket: bucketName,
    rootDir: baseDir,
    incomingDir,
    vaultDir,
    ensureBaseDirs,
    putFromLocalFile,
    putBuffer,
    writeFolderSummary,
    getReadStream,
    deleteObject,
    deletePractitionerFolder,
  };
}
