import { STSClient, AssumeRoleCommand } from '@aws-sdk/client-sts';
import { S3Client, HeadBucketCommand } from '@aws-sdk/client-s3';
import type { AWSCredentials, CredentialProvider } from './types.js';
import {
  CredentialValidationError,
  IAMRoleAssumptionError,
  mapAWSError,
} from './errors.js';
import {
  DEFAULT_ROLE_DURATION_SECONDS,
  MAX_ROLE_DURATION_SECONDS,
  MIN_ROLE_DURATION_SECONDS,
  S3_TIMEOUT_MS,
  STS_TIMEOUT_MS,
} from './config.js';
import {
  validateBucketName,
  validateExternalId,
  validateIamRoleArn,
} from './validation.js';

export interface IamRoleProviderConfig {
  roleArn: string;
  externalId: string;
  bucketName: string;
  region: string;
  sessionName?: string;
  durationSeconds?: number;
  sessionTags?: Array<{ Key: string; Value: string }>;
  endpoint?: string;
  requestTimeoutMs?: number;
  /** Optional pre-configured STS client (useful for testing). */
  stsClient?: STSClient;
  /** Optional S3 client factory (useful for testing). */
  s3ClientFactory?: (credentials: AWSCredentials) => S3Client;
}

const SESSION_NAME_REGEX = /^[\w+=,.@-]{2,64}$/;

/**
 * Obtains short-lived AWS credentials via STS `AssumeRole` using a required
 * `sts:ExternalId` to prevent confused-deputy attacks.
 */
export class IamRoleProvider implements CredentialProvider {
  private readonly config: IamRoleProviderConfig;
  private readonly durationSeconds: number;

  constructor(config: IamRoleProviderConfig) {
    const arnResult = validateIamRoleArn(config.roleArn);
    if (!arnResult.isValid) {
      throw new IAMRoleAssumptionError(
        `Invalid IAM role ARN: ${arnResult.errors.join('; ')}`,
        config.roleArn
      );
    }

    const externalIdResult = validateExternalId(config.externalId);
    if (!externalIdResult.isValid) {
      throw new IAMRoleAssumptionError(
        `Invalid external ID: ${externalIdResult.errors.join('; ')}`,
        config.roleArn
      );
    }

    const bucketResult = validateBucketName(config.bucketName);
    if (!bucketResult.isValid) {
      throw new IAMRoleAssumptionError(
        `Invalid S3 bucket name: ${bucketResult.errors.join('; ')}`,
        config.roleArn
      );
    }

    if (!config.region || typeof config.region !== 'string') {
      throw new IAMRoleAssumptionError(
        'AWS region is required for IAM role credential provider',
        config.roleArn
      );
    }

    const durationSeconds =
      config.durationSeconds ?? DEFAULT_ROLE_DURATION_SECONDS;
    if (
      !Number.isInteger(durationSeconds) ||
      durationSeconds < MIN_ROLE_DURATION_SECONDS ||
      durationSeconds > MAX_ROLE_DURATION_SECONDS
    ) {
      throw new IAMRoleAssumptionError(
        `durationSeconds must be an integer between ${MIN_ROLE_DURATION_SECONDS} and ${MAX_ROLE_DURATION_SECONDS}`,
        config.roleArn
      );
    }

    if (
      config.sessionName !== undefined &&
      !SESSION_NAME_REGEX.test(config.sessionName)
    ) {
      throw new IAMRoleAssumptionError(
        'sessionName must be 2–64 characters matching [\\w+=,.@-]',
        config.roleArn
      );
    }

    this.config = config;
    this.durationSeconds = durationSeconds;
  }

  async getCredentials(): Promise<AWSCredentials> {
    const stsClient =
      this.config.stsClient ??
      new STSClient({
        region: this.config.region,
        requestHandler: {
          requestTimeout: this.config.requestTimeoutMs ?? STS_TIMEOUT_MS,
        },
      });

    const sessionName =
      this.config.sessionName ?? `upload-session-${Date.now()}`;

    try {
      const command = new AssumeRoleCommand({
        RoleArn: this.config.roleArn,
        RoleSessionName: sessionName,
        ExternalId: this.config.externalId,
        DurationSeconds: this.durationSeconds,
        ...(this.config.sessionTags &&
          this.config.sessionTags.length > 0 && {
            Tags: this.config.sessionTags,
          }),
      });

      const response = await stsClient.send(command);

      if (
        !response.Credentials?.AccessKeyId ||
        !response.Credentials.SecretAccessKey ||
        !response.Credentials.SessionToken
      ) {
        throw new IAMRoleAssumptionError(
          'Failed to assume IAM role: incomplete credentials returned',
          this.config.roleArn,
          this.config.externalId
        );
      }

      return {
        accessKeyId: response.Credentials.AccessKeyId,
        secretAccessKey: response.Credentials.SecretAccessKey,
        sessionToken: response.Credentials.SessionToken,
        expiration: response.Credentials.Expiration,
      };
    } catch (error) {
      if (error instanceof IAMRoleAssumptionError) {
        throw error;
      }
      const errorMessage = mapAWSError(error);
      throw new IAMRoleAssumptionError(
        `Failed to assume IAM role: ${errorMessage}`,
        this.config.roleArn,
        this.config.externalId,
        error
      );
    }
  }

  async validate(): Promise<boolean> {
    try {
      const credentials = await this.getCredentials();
      const s3Client = this.config.s3ClientFactory
        ? this.config.s3ClientFactory(credentials)
        : new S3Client({
            region: this.config.region,
            credentials: {
              accessKeyId: credentials.accessKeyId,
              secretAccessKey: credentials.secretAccessKey,
              sessionToken: credentials.sessionToken,
            },
            requestHandler: {
              requestTimeout: this.config.requestTimeoutMs ?? S3_TIMEOUT_MS,
            },
            ...(this.config.endpoint && { endpoint: this.config.endpoint }),
          });

      await s3Client.send(
        new HeadBucketCommand({
          Bucket: this.config.bucketName,
        })
      );

      return true;
    } catch (error) {
      const errorMessage = mapAWSError(error);
      throw new CredentialValidationError(
        `IAM role credential validation failed: ${errorMessage}`,
        this.config.bucketName,
        this.config.region,
        error
      );
    }
  }
}
