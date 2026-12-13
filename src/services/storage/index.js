// backend/src/services/storage/index.js
import env from '../../config/env.js';
import { createLocalStorageProvider } from './localStorage.provider.js';
import { createS3StorageProvider } from './s3Storage.provider.js';

export function createStorageProvider(config = env) {
  const provider = (config.STORAGE_PROVIDER || 'local').toLowerCase();
  if (provider === 's3') {
    return createS3StorageProvider({
      bucket: config.S3_BUCKET,
      region: config.S3_REGION,
      kmsKeyId: config.S3_KMS_KEY_ID,
    });
  }
  return createLocalStorageProvider({
    rootDir: config.KYC_STORAGE_DIR,
    bucketName: 'local-kyc-vault',
  });
}
