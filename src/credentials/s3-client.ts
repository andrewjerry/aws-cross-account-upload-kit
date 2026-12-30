import { S3Client, type S3ClientConfig } from '@aws-sdk/client-s3';
import type { AWSCredentials } from './types.js';
import { S3_TIMEOUT_MS } from './config.js';

export interface CreateS3ClientOptions {
  region: string;
  credentials: AWSCredentials;
  endpoint?: string;
  requestTimeoutMs?: number;
  forcePathStyle?: boolean;
}

/**
 * Creates a configured S3 client from temporary credentials and explicit
 * region/endpoint settings.
 */
export function createS3Client(options: CreateS3ClientOptions): S3Client {
  const config: S3ClientConfig = {
    region: options.region,
    credentials: {
      accessKeyId: options.credentials.accessKeyId,
      secretAccessKey: options.credentials.secretAccessKey,
      ...(options.credentials.sessionToken && {
        sessionToken: options.credentials.sessionToken,
      }),
    },
    requestHandler: {
      requestTimeout: options.requestTimeoutMs ?? S3_TIMEOUT_MS,
    },
    ...(options.endpoint && { endpoint: options.endpoint }),
    ...(options.forcePathStyle !== undefined && {
      forcePathStyle: options.forcePathStyle,
    }),
  };

  return new S3Client(config);
}
