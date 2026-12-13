// backend/src/services/storage/s3Storage.provider.js
// Future cloud storage adapter (AWS S3 / Cloudflare R2 / GCS in India region ap-south-1).
// Implements the exact same contract as localStorage.provider.js so switching from
// your laptop disk to cloud KMS-encrypted object storage only requires setting:
//   STORAGE_PROVIDER=s3
//   S3_BUCKET=psycbridge-kyc-vault-prod
//   S3_REGION=ap-south-1
//   S3_KMS_KEY_ID=arn:aws:kms:ap-south-1:...

function notConfigured(method) {
  return Object.assign(
    new Error(`Cloud storage provider (s3.${method}) is reserved for deployment. Set STORAGE_PROVIDER=local for laptop storage, or wire @aws-sdk/client-s3 here.`),
    { statusCode: 501, code: 'CLOUD_STORAGE_NOT_CONFIGURED' },
  );
}

export function createS3StorageProvider({ bucket, region = 'ap-south-1', kmsKeyId = '' }) {
  return {
    provider: 's3',
    bucket: bucket || 'unconfigured-s3-bucket',
    region,
    kmsKeyId,
    async ensureBaseDirs() {
      // TODO [CLOUD]: Verify S3 bucket reachability with HeadBucketCommand
    },
    async putFromLocalFile() {
      // TODO [CLOUD]: Stream sourcePath with PutObjectCommand({
      //   Bucket: bucket, Key: `vault/${folderName}/${fileName}`,
      //   ServerSideEncryption: kmsKeyId ? 'aws:kms' : 'AES256', SSEKMSKeyId: kmsKeyId || undefined,
      //   ContentType: manifestEntry?.mimeType, ChecksumSHA256: ...
      // }), then fs.unlink(sourcePath).
      throw notConfigured('putFromLocalFile');
    },
    async writeFolderSummary() {
      throw notConfigured('writeFolderSummary');
    },
    async getReadStream() {
      // TODO [CLOUD]: Return GetObjectCommand Body stream (or short-lived getSignedUrl 120s)
      throw notConfigured('getReadStream');
    },
    async deleteObject() {
      throw notConfigured('deleteObject');
    },
    async deletePractitionerFolder() {
      throw notConfigured('deletePractitionerFolder');
    },
  };
}
