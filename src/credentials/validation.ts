export interface ConfigValidationResult {
  isValid: boolean;
  errors: string[];
}

export interface IamRoleConfig {
  roleArn: string;
  accountId: string;
  externalId?: string;
}

/**
 * AWS IAM role names allow alphanumeric characters plus `+=,.@_-`, 1–64 chars.
 * Paths in role ARNs are intentionally disallowed to keep template roles flat.
 */
export const IAM_ROLE_NAME_REGEX = /^[A-Za-z0-9+=,.@_-]{1,64}$/;

/**
 * IAM role ARN format: `arn:aws:iam::<12-digit-account-id>:role/<role-name>`.
 */
export const IAM_ROLE_ARN_REGEX =
  /^arn:aws:iam::(\d{12}):role\/([A-Za-z0-9+=,.@_-]{1,64})$/;

/** AWS account IDs are always exactly 12 ASCII digits. */
export const AWS_ACCOUNT_ID_REGEX = /^\d{12}$/;

/**
 * External ID allowlist matching AWS IAM's safe character subset with a
 * minimum length of 16 characters to prevent low-entropy confused-deputy values.
 */
export const EXTERNAL_ID_REGEX = /^[A-Za-z0-9+=,.@:/_-]{16,128}$/;

/**
 * S3 bucket naming rules (RFC-style DNS labels, 3–63 chars). Rejects `..` and
 * IPv4-formatted strings separately below per AWS S3 restrictions.
 */
const S3_BUCKET_NAME_REGEX = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const IPV4_LITERAL_REGEX = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export function validateIamRoleName(roleName: string): ConfigValidationResult {
  if (!roleName || typeof roleName !== 'string') {
    return { isValid: false, errors: ['IAM role name is required'] };
  }

  if (!IAM_ROLE_NAME_REGEX.test(roleName)) {
    return {
      isValid: false,
      errors: [
        'IAM role name must be 1–64 characters containing only letters, numbers, or + = , . @ _ -',
      ],
    };
  }

  return { isValid: true, errors: [] };
}

export function validateIamRoleArn(roleArn: string): ConfigValidationResult {
  if (!roleArn || typeof roleArn !== 'string') {
    return { isValid: false, errors: ['IAM role ARN is required'] };
  }

  if (!IAM_ROLE_ARN_REGEX.test(roleArn)) {
    return {
      isValid: false,
      errors: [
        'IAM role ARN must match arn:aws:iam::ACCOUNT_ID:role/ROLE_NAME (12-digit account ID, 1–64 char role name)',
      ],
    };
  }

  return { isValid: true, errors: [] };
}

export function validateAwsAccountId(
  accountId: string
): ConfigValidationResult {
  if (!accountId || typeof accountId !== 'string') {
    return { isValid: false, errors: ['AWS account ID is required'] };
  }

  if (!AWS_ACCOUNT_ID_REGEX.test(accountId)) {
    return {
      isValid: false,
      errors: ['AWS account ID must be exactly 12 digits'],
    };
  }

  return { isValid: true, errors: [] };
}

export function validateExternalId(externalId: string): ConfigValidationResult {
  if (!externalId || typeof externalId !== 'string') {
    return { isValid: false, errors: ['External ID is required'] };
  }

  if (!EXTERNAL_ID_REGEX.test(externalId)) {
    return {
      isValid: false,
      errors: [
        'External ID must be 16–128 characters containing only letters, numbers, or + = , . @ : / _ -',
      ],
    };
  }

  return { isValid: true, errors: [] };
}

export function validateBucketName(bucketName: string): ConfigValidationResult {
  if (!bucketName || typeof bucketName !== 'string') {
    return { isValid: false, errors: ['S3 bucket name is required'] };
  }

  const errors: string[] = [];

  if (!S3_BUCKET_NAME_REGEX.test(bucketName)) {
    errors.push(
      'S3 bucket name must be 3–63 lowercase letters, numbers, dots, or hyphens, starting and ending with a letter or number'
    );
  }

  if (bucketName.includes('..')) {
    errors.push('S3 bucket name must not contain consecutive periods (..)');
  }

  if (IPV4_LITERAL_REGEX.test(bucketName)) {
    errors.push('S3 bucket name must not be formatted as an IPv4 address');
  }

  return { isValid: errors.length === 0, errors };
}

export function validateIamRoleConfiguration(
  config: IamRoleConfig
): ConfigValidationResult {
  const errors: string[] = [];

  const accountIdResult = validateAwsAccountId(config.accountId);
  if (!accountIdResult.isValid) {
    errors.push(...accountIdResult.errors);
  }

  const roleArnResult = validateIamRoleArn(config.roleArn);
  if (!roleArnResult.isValid) {
    errors.push(...roleArnResult.errors);
  }

  if (config.externalId !== undefined) {
    const externalIdResult = validateExternalId(config.externalId);
    if (!externalIdResult.isValid) {
      errors.push(...externalIdResult.errors);
    }
  }

  if (accountIdResult.isValid && roleArnResult.isValid) {
    const match = config.roleArn.match(IAM_ROLE_ARN_REGEX);
    const roleArnAccountId = match?.[1];
    if (roleArnAccountId && roleArnAccountId !== config.accountId) {
      errors.push(
        `Account ID in role ARN (${roleArnAccountId}) does not match provided account ID (${config.accountId})`
      );
    }
  }

  return { isValid: errors.length === 0, errors };
}
