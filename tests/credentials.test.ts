import { describe, expect, it, vi } from 'vitest';
import type { STSClient } from '@aws-sdk/client-sts';
import type { S3Client } from '@aws-sdk/client-s3';
import {
  CredentialCache,
  CredentialValidationError,
  IAMRoleAssumptionError,
  IamRoleProvider,
  generateExternalId,
  testIamRoleAndPermissions,
  testIamRoleAssumption,
  validateAwsAccountId,
  validateBucketName,
  validateExternalId,
  validateIamRoleArn,
  validateIamRoleConfiguration,
  validateIamRoleName,
  verifyS3Permissions,
} from '../src/credentials/index.js';

function syntheticCredentials(expiration?: Date, suffix = '1') {
  return {
    AccessKeyId: ['TEST', 'KEY', suffix].join('_'),
    SecretAccessKey: ['TEST', 'SECRET', suffix].join('_'),
    SessionToken: ['TEST', 'TOKEN', suffix].join('_'),
    Expiration: expiration,
  };
}

describe('generateExternalId', () => {
  it('generates unique high-entropy values passing validateExternalId', () => {
    const ids = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const id = generateExternalId();
      expect(id.startsWith('ext_')).toBe(true);
      expect(id.length).toBeGreaterThanOrEqual(36);
      expect(validateExternalId(id).isValid).toBe(true);
      ids.add(id);
    }
    expect(ids.size).toBe(50);
  });

  it('rejects byteLength below 16', () => {
    expect(() => generateExternalId({ byteLength: 8 })).toThrow(RangeError);
    expect(() => generateExternalId({ byteLength: 15 })).toThrow(RangeError);
    expect(() => generateExternalId({ byteLength: 65 })).toThrow(RangeError);
  });

  it('rejects prefixes with invalid IAM characters', () => {
    expect(() => generateExternalId({ prefix: 'bad prefix ' })).toThrow();
    expect(() => generateExternalId({ prefix: 'bad"quote' })).toThrow();
  });
});

describe('IAM validation helpers', () => {
  it('validates account IDs, role names, role ARNs, and consistency', () => {
    expect(validateAwsAccountId('123456789012').isValid).toBe(true);
    expect(validateAwsAccountId('12345678901').isValid).toBe(false);
    expect(validateAwsAccountId('12345678901a').isValid).toBe(false);

    expect(validateIamRoleName('UploadRole_01-prod').isValid).toBe(true);
    expect(validateIamRoleName('role/with/slash').isValid).toBe(false);
    expect(validateIamRoleName('a'.repeat(65)).isValid).toBe(false);
    expect(validateIamRoleName('bad"name').isValid).toBe(false);

    expect(
      validateIamRoleArn('arn:aws:iam::123456789012:role/UploadRole').isValid
    ).toBe(true);
    expect(
      validateIamRoleArn('arn:aws:iam::123456789012:user/NotARole').isValid
    ).toBe(false);

    expect(
      validateIamRoleConfiguration({
        accountId: '123456789012',
        roleArn: 'arn:aws:iam::999999999999:role/UploadRole',
      }).isValid
    ).toBe(false);
  });

  it('rejects invalid bucket names including consecutive dots and IPv4 literals', () => {
    expect(validateBucketName('example-uploads-bucket').isValid).toBe(true);
    expect(validateBucketName('my..bucket').isValid).toBe(false);
    expect(validateBucketName('192.0.2.1').isValid).toBe(false);
    expect(validateBucketName('UPPERCASE').isValid).toBe(false);
    expect(validateBucketName('ab').isValid).toBe(false);
  });

  it('rejects short or unsafe external IDs', () => {
    expect(validateExternalId('short').isValid).toBe(false);
    expect(validateExternalId('a'.repeat(15)).isValid).toBe(false);
    expect(validateExternalId('a'.repeat(129)).isValid).toBe(false);
    expect(validateExternalId('ext_contains$dollar!').isValid).toBe(false);
  });
});

describe('CredentialCache', () => {
  it('returns cached credentials until within refresh buffer window', async () => {
    let nowMs = 1_000_000;
    const cache = new CredentialCache({
      refreshBufferMs: 5 * 60 * 1000,
      now: () => nowMs,
    });

    let calls = 0;
    const provider = {
      async getCredentials() {
        calls++;
        return {
          accessKeyId: `TEST_KEY_${calls}`,
          secretAccessKey: `TEST_SECRET_${calls}`,
          sessionToken: `TEST_TOKEN_${calls}`,
          expiration: new Date(nowMs + 10 * 60 * 1000),
        };
      },
      async validate() {
        return true;
      },
    };

    const first = await cache.get('tenant-1', provider);
    expect(first.accessKeyId).toBe('TEST_KEY_1');
    expect(calls).toBe(1);

    // 4 minutes elapsed (6 minutes remaining > 5 minute buffer) -> cache hit
    nowMs += 4 * 60 * 1000;
    const second = await cache.get('tenant-1', provider);
    expect(second.accessKeyId).toBe('TEST_KEY_1');
    expect(calls).toBe(1);

    // 6 minutes elapsed (4 minutes remaining <= 5 minute buffer) -> refresh
    nowMs += 2 * 60 * 1000;
    const third = await cache.get('tenant-1', provider);
    expect(third.accessKeyId).toBe('TEST_KEY_2');
    expect(calls).toBe(2);
  });

  it('evicts cached entry when refresh fails', async () => {
    let shouldFail = false;
    let calls = 0;
    let nowMs = 1_000_000;
    const cache = new CredentialCache({
      refreshBufferMs: 60_000,
      now: () => nowMs,
    });

    const provider = {
      async getCredentials() {
        calls++;
        if (shouldFail) {
          throw new Error('STS unavailable');
        }
        return {
          accessKeyId: `TEST_KEY_${calls}`,
          secretAccessKey: `TEST_SECRET_${calls}`,
          expiration: new Date(nowMs + 120_000),
        };
      },
      async validate() {
        return true;
      },
    };

    await cache.get('tenant-1', provider);
    nowMs += 90_000;
    shouldFail = true;
    await expect(cache.get('tenant-1', provider)).rejects.toThrow(
      'STS unavailable'
    );

    shouldFail = false;
    const recovered = await cache.get('tenant-1', provider);
    expect(recovered.accessKeyId).toBe('TEST_KEY_3');
  });
});

describe('IamRoleProvider', () => {
  const validExternalId = generateExternalId();

  it('rejects invalid constructor configuration', () => {
    expect(
      () =>
        new IamRoleProvider({
          roleArn: 'invalid-arn',
          externalId: validExternalId,
          bucketName: 'example-uploads',
          region: 'us-east-1',
        })
    ).toThrow(IAMRoleAssumptionError);

    expect(
      () =>
        new IamRoleProvider({
          roleArn: 'arn:aws:iam::123456789012:role/UploadRole',
          externalId: 'short',
          bucketName: 'example-uploads',
          region: 'us-east-1',
        })
    ).toThrow(IAMRoleAssumptionError);

    expect(
      () =>
        new IamRoleProvider({
          roleArn: 'arn:aws:iam::123456789012:role/UploadRole',
          externalId: validExternalId,
          bucketName: 'example-uploads',
          region: 'us-east-1',
          durationSeconds: 300,
        })
    ).toThrow(IAMRoleAssumptionError);
  });

  it('assumes role with mocked STSClient and validates bucket access', async () => {
    const expiration = new Date(Date.now() + 3600_000);
    const stsSend = vi.fn().mockResolvedValue({
      Credentials: syntheticCredentials(expiration),
    });
    const s3Send = vi.fn().mockResolvedValue({});

    const provider = new IamRoleProvider({
      roleArn: 'arn:aws:iam::123456789012:role/UploadRole',
      externalId: validExternalId,
      bucketName: 'example-uploads',
      region: 'us-east-1',
      sessionName: 'upload-test',
      stsClient: { send: stsSend } as unknown as STSClient,
      s3ClientFactory: () => ({ send: s3Send }) as unknown as S3Client,
    });

    const creds = await provider.getCredentials();
    expect(creds.accessKeyId).toBe('TEST_KEY_1');
    expect(stsSend).toHaveBeenCalledTimes(1);

    const commandArg = stsSend.mock.calls[0]?.[0] as {
      input: Record<string, unknown>;
    };
    expect(commandArg.input.ExternalId).toBe(validExternalId);
    expect(commandArg.input.RoleArn).toBe(
      'arn:aws:iam::123456789012:role/UploadRole'
    );

    await expect(provider.validate()).resolves.toBe(true);
    expect(s3Send).toHaveBeenCalledTimes(1);
  });

  it('wraps S3 validation failures in CredentialValidationError', async () => {
    const stsSend = vi.fn().mockResolvedValue({
      Credentials: syntheticCredentials(new Date(Date.now() + 3600_000)),
    });
    const s3Send = vi.fn().mockRejectedValue({ name: 'AccessDenied' });

    const provider = new IamRoleProvider({
      roleArn: 'arn:aws:iam::123456789012:role/UploadRole',
      externalId: validExternalId,
      bucketName: 'example-uploads',
      region: 'us-east-1',
      stsClient: { send: stsSend } as unknown as STSClient,
      s3ClientFactory: () => ({ send: s3Send }) as unknown as S3Client,
    });

    await expect(provider.validate()).rejects.toThrow(
      CredentialValidationError
    );
  });
});

describe('testIamRoleAssumption & verifyS3Permissions', () => {
  const validExternalId = generateExternalId();

  it('smoke-tests assumption and aborts multipart upload during permission check', async () => {
    const stsSend = vi.fn().mockResolvedValue({
      Credentials: syntheticCredentials(new Date(Date.now() + 900_000)),
    });
    const s3Send = vi.fn().mockImplementation((cmd: { constructor: { name: string } }) => {
      if (cmd.constructor.name === 'CreateMultipartUploadCommand') {
        return Promise.resolve({ UploadId: 'upload-123' });
      }
      return Promise.resolve({});
    });

    const result = await testIamRoleAndPermissions({
      roleArn: 'arn:aws:iam::123456789012:role/UploadRole',
      externalId: validExternalId,
      bucketName: 'example-uploads',
      region: 'us-east-1',
      stsClient: { send: stsSend } as unknown as STSClient,
      s3Client: { send: s3Send } as unknown as S3Client,
    });

    expect(result.assumption.success).toBe(true);
    expect(result.permissions.success).toBe(true);
    expect(result.permissions.permissions).toEqual({
      headBucket: true,
      createMultipartUpload: true,
      abortMultipartUpload: true,
      listMultipartUploadParts: true,
    });
  });

  it('fails closed on invalid inputs without calling AWS clients', async () => {
    const stsSend = vi.fn();
    const res = await testIamRoleAssumption({
      roleArn: 'arn:aws:iam::bad:role/UploadRole',
      externalId: validExternalId,
      stsClient: { send: stsSend } as unknown as STSClient,
    });
    expect(res.success).toBe(false);
    expect(stsSend).not.toHaveBeenCalled();

    const s3Send = vi.fn();
    const permRes = await verifyS3Permissions({
      credentials: { accessKeyId: 'TEST_KEY_1', secretAccessKey: 'TEST_SECRET_1' },
      bucketName: '192.0.2.1',
      region: 'us-east-1',
      s3Client: { send: s3Send } as unknown as S3Client,
    });
    expect(permRes.success).toBe(false);
    expect(s3Send).not.toHaveBeenCalled();
  });
});
