import { IAMRoleValidationError } from '../credentials/errors.js';
import {
  validateAwsAccountId,
  validateBucketName,
  validateExternalId,
  validateIamRoleName,
} from '../credentials/validation.js';

export interface TemplateConfig {
  /** 12-digit AWS account ID trusted to assume the generated role. */
  trustedAccountId: string;
  /** IAM role name matching `/^[A-Za-z0-9+=,.@_-]{1,64}$/`. */
  roleName: string;
  /** Target S3 bucket name (DNS-style, no `..`, no IPv4 literal). */
  bucketName: string;
  /** High-entropy `sts:ExternalId` (16–128 safe IAM characters). */
  externalId: string;
  /** Optional single-line description without quotes, backslashes, or `${`. */
  description?: string;
}

const MAX_DESCRIPTION_LENGTH = 256;

/**
 * Validates `description` before interpolating into HCL strings or CFN templates.
 * Rejects newlines, quotes, backslashes, control characters, and Terraform
 * interpolation sequences (`${`).
 */
export function validateTemplateDescription(description: string): string[] {
  const errors: string[] = [];

  if (typeof description !== 'string') {
    return ['Description must be a string'];
  }

  if (description.length > MAX_DESCRIPTION_LENGTH) {
    errors.push(
      `Description must be ${MAX_DESCRIPTION_LENGTH} characters or less`
    );
  }

  if (/[\r\n]/.test(description)) {
    errors.push('Description must not contain newline characters');
  }

  if (/["'\\]/.test(description)) {
    errors.push('Description must not contain quotes or backslashes');
  }

  if (description.includes('${')) {
    errors.push('Description must not contain interpolation sequences (${)');
  }

  const controlChars = new RegExp(
    `[${String.fromCharCode(0)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]`
  );
  if (controlChars.test(description)) {
    errors.push('Description must not contain control characters');
  }

  return errors;
}

/**
 * Strictly validates all template parameters before interpolation into
 * Terraform HCL or CloudFormation templates. Throws `IAMRoleValidationError`
 * if any parameter is invalid.
 */
export function assertValidTemplateConfig(config: TemplateConfig): void {
  const errors: string[] = [];

  const accountResult = validateAwsAccountId(config.trustedAccountId);
  if (!accountResult.isValid) {
    errors.push(
      ...accountResult.errors.map(err => `trustedAccountId: ${err}`)
    );
  }

  const roleResult = validateIamRoleName(config.roleName);
  if (!roleResult.isValid) {
    errors.push(...roleResult.errors.map(err => `roleName: ${err}`));
  }

  const bucketResult = validateBucketName(config.bucketName);
  if (!bucketResult.isValid) {
    errors.push(...bucketResult.errors.map(err => `bucketName: ${err}`));
  }

  const externalIdResult = validateExternalId(config.externalId);
  if (!externalIdResult.isValid) {
    errors.push(...externalIdResult.errors.map(err => `externalId: ${err}`));
  }

  if (config.description !== undefined) {
    const descriptionErrors = validateTemplateDescription(config.description);
    if (descriptionErrors.length > 0) {
      errors.push(...descriptionErrors.map(err => `description: ${err}`));
    }
  }

  if (errors.length > 0) {
    throw new IAMRoleValidationError(
      `Invalid IAM template configuration: ${errors.join('; ')}`,
      errors
    );
  }
}
