import { PutObjectCommand, type S3Client } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { validateBucketName } from '../credentials/validation.js';
import { validateS3Key } from './input-validation.js';

export interface PresignedPutUrlOptions {
  bucketName: string;
  key: string;
  contentType?: string;
  contentLength?: number;
  /** Lifetime in seconds (1–3600, default: 300). */
  expiresInSeconds?: number;
}

const DEFAULT_EXPIRES_IN_SECONDS = 300;
const MIN_EXPIRES_IN_SECONDS = 1;
const MAX_EXPIRES_IN_SECONDS = 3600;

/**
 * Creates a short-lived presigned `PutObject` URL after validating bucket
 * name, object key, and expiration bounds.
 */
export async function createPresignedPutUrl(
  s3Client: S3Client,
  options: PresignedPutUrlOptions
): Promise<string> {
  const bucketResult = validateBucketName(options.bucketName);
  if (!bucketResult.isValid) {
    throw new Error(`Invalid bucket name: ${bucketResult.errors.join('; ')}`);
  }

  const keyResult = validateS3Key(options.key);
  if (!keyResult.valid) {
    throw new Error(`Invalid S3 key: ${keyResult.error}`);
  }

  const expiresIn = options.expiresInSeconds ?? DEFAULT_EXPIRES_IN_SECONDS;
  if (
    !Number.isInteger(expiresIn) ||
    expiresIn < MIN_EXPIRES_IN_SECONDS ||
    expiresIn > MAX_EXPIRES_IN_SECONDS
  ) {
    throw new RangeError(
      `expiresInSeconds must be an integer between ${MIN_EXPIRES_IN_SECONDS} and ${MAX_EXPIRES_IN_SECONDS}`
    );
  }

  const command = new PutObjectCommand({
    Bucket: options.bucketName,
    Key: options.key,
    ...(options.contentType && { ContentType: options.contentType }),
    ...(options.contentLength !== undefined && {
      ContentLength: options.contentLength,
    }),
  });

  return getSignedUrl(s3Client, command, { expiresIn });
}
