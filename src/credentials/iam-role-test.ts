import {
  STSClient,
  AssumeRoleCommand,
  type AssumeRoleCommandOutput,
} from '@aws-sdk/client-sts';
import {
  S3Client,
  CreateMultipartUploadCommand,
  AbortMultipartUploadCommand,
  ListPartsCommand,
  HeadBucketCommand,
} from '@aws-sdk/client-s3';
import type { AWSCredentials } from './types.js';
import { S3_TIMEOUT_MS, STS_TIMEOUT_MS } from './config.js';
import { mapAWSError } from './errors.js';
import {
  validateBucketName,
  validateExternalId,
  validateIamRoleArn,
} from './validation.js';

export interface IamRoleTestResult {
  success: boolean;
  credentials?: AWSCredentials;
  error?: string;
  errorCode?: string;
}

export interface PermissionCheck {
  success: boolean;
  permissions: {
    headBucket: boolean;
    createMultipartUpload: boolean;
    abortMultipartUpload: boolean;
    listMultipartUploadParts: boolean;
  };
  errors: string[];
}

export interface TestIamRoleAssumptionOptions {
  roleArn: string;
  externalId: string;
  region?: string;
  sessionName?: string;
  stsClient?: STSClient;
}

export interface VerifyS3PermissionsOptions {
  credentials: AWSCredentials;
  bucketName: string;
  region: string;
  endpoint?: string;
  testKeyPrefix?: string;
  s3Client?: S3Client;
}

/**
 * Attempts a short (15-minute) STS `AssumeRole` call to verify the role ARN,
 * trust policy, and `sts:ExternalId`.
 */
export async function testIamRoleAssumption(
  options: TestIamRoleAssumptionOptions
): Promise<IamRoleTestResult> {
  const arnResult = validateIamRoleArn(options.roleArn);
  if (!arnResult.isValid) {
    return {
      success: false,
      error: arnResult.errors.join('; '),
      errorCode: 'ValidationError',
    };
  }

  const externalIdResult = validateExternalId(options.externalId);
  if (!externalIdResult.isValid) {
    return {
      success: false,
      error: externalIdResult.errors.join('; '),
      errorCode: 'ValidationError',
    };
  }

  const stsClient =
    options.stsClient ??
    new STSClient({
      region: options.region ?? 'us-east-1',
      requestHandler: {
        requestTimeout: STS_TIMEOUT_MS,
      },
    });

  try {
    const command = new AssumeRoleCommand({
      RoleArn: options.roleArn,
      RoleSessionName: options.sessionName ?? `role-test-${Date.now()}`,
      ExternalId: options.externalId,
      DurationSeconds: 900,
    });

    const response: AssumeRoleCommandOutput = await stsClient.send(command);

    if (
      !response.Credentials?.AccessKeyId ||
      !response.Credentials.SecretAccessKey ||
      !response.Credentials.SessionToken
    ) {
      return {
        success: false,
        error: 'Incomplete credentials returned from AssumeRole',
      };
    }

    return {
      success: true,
      credentials: {
        accessKeyId: response.Credentials.AccessKeyId,
        secretAccessKey: response.Credentials.SecretAccessKey,
        sessionToken: response.Credentials.SessionToken,
        expiration: response.Credentials.Expiration,
      },
    };
  } catch (error) {
    const errorMessage = mapAWSError(error);
    const errorCode =
      error && typeof error === 'object' && 'name' in error
        ? String(error.name)
        : undefined;

    return {
      success: false,
      error: errorMessage,
      errorCode,
    };
  }
}

/**
 * Smoke-tests multipart upload permissions without writing any object bytes.
 * Always aborts the initiated multipart upload when possible.
 *
 * Note: `s3:CompleteMultipartUpload` is intentionally not exercised here
 * because completing requires uploading at least one object part.
 */
export async function verifyS3Permissions(
  options: VerifyS3PermissionsOptions
): Promise<PermissionCheck> {
  const permissions = {
    headBucket: false,
    createMultipartUpload: false,
    abortMultipartUpload: false,
    listMultipartUploadParts: false,
  };
  const errors: string[] = [];

  const bucketResult = validateBucketName(options.bucketName);
  if (!bucketResult.isValid) {
    return {
      success: false,
      permissions,
      errors: bucketResult.errors,
    };
  }

  const s3Client =
    options.s3Client ??
    new S3Client({
      region: options.region,
      credentials: options.credentials,
      requestHandler: {
        requestTimeout: S3_TIMEOUT_MS,
      },
      ...(options.endpoint && { endpoint: options.endpoint }),
    });

  try {
    await s3Client.send(
      new HeadBucketCommand({
        Bucket: options.bucketName,
      })
    );
    permissions.headBucket = true;
  } catch (error) {
    errors.push(`HeadBucket permission check failed: ${mapAWSError(error)}`);
  }

  const prefix = options.testKeyPrefix ?? 'permission-test';
  const testKey = `${prefix}-${Date.now()}.tmp`;

  try {
    const createResponse = await s3Client.send(
      new CreateMultipartUploadCommand({
        Bucket: options.bucketName,
        Key: testKey,
        ContentType: 'application/octet-stream',
      })
    );

    if (createResponse.UploadId) {
      permissions.createMultipartUpload = true;

      try {
        await s3Client.send(
          new ListPartsCommand({
            Bucket: options.bucketName,
            Key: testKey,
            UploadId: createResponse.UploadId,
          })
        );
        permissions.listMultipartUploadParts = true;
      } catch (error) {
        errors.push(
          `ListMultipartUploadParts permission check failed: ${mapAWSError(error)}`
        );
      } finally {
        try {
          await s3Client.send(
            new AbortMultipartUploadCommand({
              Bucket: options.bucketName,
              Key: testKey,
              UploadId: createResponse.UploadId,
            })
          );
          permissions.abortMultipartUpload = true;
        } catch (error) {
          errors.push(
            `AbortMultipartUpload permission check failed: ${mapAWSError(error)}`
          );
        }
      }
    }
  } catch (error) {
    errors.push(
      `CreateMultipartUpload permission check failed: ${mapAWSError(error)}`
    );
  }

  const success =
    permissions.headBucket &&
    permissions.createMultipartUpload &&
    permissions.listMultipartUploadParts &&
    permissions.abortMultipartUpload;

  return { success, permissions, errors };
}

export async function testIamRoleAndPermissions(options: {
  roleArn: string;
  externalId: string;
  bucketName: string;
  region: string;
  endpoint?: string;
  stsClient?: STSClient;
  s3Client?: S3Client;
}): Promise<{
  assumption: IamRoleTestResult;
  permissions: PermissionCheck;
}> {
  const assumption = await testIamRoleAssumption({
    roleArn: options.roleArn,
    externalId: options.externalId,
    region: options.region === 'auto' ? 'us-east-1' : options.region,
    stsClient: options.stsClient,
  });

  if (!assumption.success || !assumption.credentials) {
    return {
      assumption,
      permissions: {
        success: false,
        permissions: {
          headBucket: false,
          createMultipartUpload: false,
          abortMultipartUpload: false,
          listMultipartUploadParts: false,
        },
        errors: ['Cannot test permissions: role assumption failed'],
      },
    };
  }

  const permissions = await verifyS3Permissions({
    credentials: assumption.credentials,
    bucketName: options.bucketName,
    region: options.region,
    endpoint: options.endpoint,
    s3Client: options.s3Client,
  });

  return { assumption, permissions };
}
