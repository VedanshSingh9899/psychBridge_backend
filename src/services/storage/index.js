// backend/src/services/storage/index.js
import path from 'node:path';
import env from '../../config/env.js';
import { createLocalStorageProvider } from './localStorage.provider.js';
import { createS3StorageProvider } from './s3Storage.provider.js';

export function createStorageProvider(config = env) {
  const provider = (config.STORAGE_PROVIDER || 'local').toLowerCase();
  if (provider === 'r2' || provider === 's3') {
    return createS3StorageProvider({
      accountId: config.R2_ACCOUNT_ID,
      endpoint: config.R2_ENDPOINT,
      accessKeyId: config.R2_ACCESS_KEY_ID,
      secretAccessKey: config.R2_SECRET_ACCESS_KEY,
      bucket: config.R2_BUCKET,
      incomingDir: path.resolve(config.KYC_STORAGE_DIR, 'incoming'),
    });
  }
  return createLocalStorageProvider({
    rootDir: config.KYC_STORAGE_DIR,
    bucketName: 'local-kyc-vault',
  });
}
