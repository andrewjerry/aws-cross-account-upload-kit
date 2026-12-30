export {
  STS_TIMEOUT_MS,
  S3_TIMEOUT_MS,
  CREDENTIAL_REFRESH_BUFFER_MS,
  MIN_ROLE_DURATION_SECONDS,
  MAX_ROLE_DURATION_SECONDS,
  DEFAULT_ROLE_DURATION_SECONDS,
} from './config.js';
export type {
  AWSCredentials,
  CachedCredentials,
  CredentialProvider,
} from './types.js';
export {
  CredentialProviderError,
  IAMRoleAssumptionError,
  CredentialValidationError,
  IAMRoleValidationError,
  mapAWSError,
} from './errors.js';
export {
  IAM_ROLE_NAME_REGEX,
  IAM_ROLE_ARN_REGEX,
  AWS_ACCOUNT_ID_REGEX,
  EXTERNAL_ID_REGEX,
  validateIamRoleName,
  validateIamRoleArn,
  validateAwsAccountId,
  validateExternalId,
  validateBucketName,
  validateIamRoleConfiguration,
  type ConfigValidationResult,
  type IamRoleConfig,
} from './validation.js';
export {
  generateExternalId,
  type GenerateExternalIdOptions,
} from './external-id.js';
export {
  CredentialCache,
  credentialCache,
  type CredentialCacheOptions,
} from './cache.js';
export { createS3Client, type CreateS3ClientOptions } from './s3-client.js';
export {
  IamRoleProvider,
  type IamRoleProviderConfig,
} from './iam-role-provider.js';
export {
  testIamRoleAssumption,
  verifyS3Permissions,
  testIamRoleAndPermissions,
  type IamRoleTestResult,
  type PermissionCheck,
  type TestIamRoleAssumptionOptions,
  type VerifyS3PermissionsOptions,
} from './iam-role-test.js';
