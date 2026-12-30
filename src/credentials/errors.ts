export class CredentialProviderError extends Error {
  public override readonly cause?: unknown;

  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = 'CredentialProviderError';
    this.cause = cause;
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, new.target);
    }
  }
}

export class IAMRoleAssumptionError extends CredentialProviderError {
  public readonly roleArn?: string;
  public readonly externalId?: string;

  constructor(
    message: string,
    roleArn?: string,
    externalId?: string,
    cause?: unknown
  ) {
    super(message, cause);
    this.name = 'IAMRoleAssumptionError';
    this.roleArn = roleArn;
    this.externalId = externalId;
  }
}

export class CredentialValidationError extends CredentialProviderError {
  public readonly bucketName?: string;
  public readonly region?: string;

  constructor(
    message: string,
    bucketName?: string,
    region?: string,
    cause?: unknown
  ) {
    super(message, cause);
    this.name = 'CredentialValidationError';
    this.bucketName = bucketName;
    this.region = region;
  }
}

export class IAMRoleValidationError extends CredentialProviderError {
  public readonly validationErrors: string[];

  constructor(message: string, validationErrors: string[], cause?: unknown) {
    super(message, cause);
    this.name = 'IAMRoleValidationError';
    this.validationErrors = validationErrors;
  }
}

export function mapAWSError(error: unknown): string {
  if (error && typeof error === 'object' && 'name' in error) {
    const errorName = String(error.name);

    switch (errorName) {
      case 'InvalidUserID.NotFound':
        return 'IAM role not found. Verify the role ARN is correct.';
      case 'AccessDenied':
        return 'Access denied. Verify the IAM role trust policy, external ID, and permissions.';
      case 'NoSuchBucket':
        return 'S3 bucket not found. Verify the bucket name is correct.';
      case 'InvalidAccessKeyId':
        return 'Invalid access key ID.';
      case 'SignatureDoesNotMatch':
        return 'Invalid credentials signature.';
      case 'TokenRefreshRequiredError':
      case 'ExpiredToken':
      case 'ExpiredTokenException':
        return 'Credentials have expired. Refresh and try again.';
      case 'MalformedPolicyDocument':
        return 'IAM policy document is malformed.';
      case 'InvalidInput':
        return 'Invalid input provided. Check the IAM role ARN and external ID.';
      case 'ValidationError':
        return 'Validation error. Verify the IAM role configuration.';
      case 'NoSuchEntity':
        return 'IAM role not found in the target AWS account.';
      case 'InvalidParameterValue':
        return 'Invalid parameter value. Check the IAM role ARN format.';
      default:
        return `AWS error: ${errorName}`;
    }
  }

  if (error instanceof Error) {
    return error.message;
  }

  return 'An unknown error occurred while accessing AWS services.';
}
