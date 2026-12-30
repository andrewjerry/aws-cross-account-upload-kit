import { randomBytes } from 'node:crypto';
import { validateExternalId } from './validation.js';

export interface GenerateExternalIdOptions {
  /** Optional prefix prepended to the random token (default: `"ext_"`). */
  prefix?: string;
  /** Number of CSPRNG bytes to encode as base64url (minimum 16, default 24). */
  byteLength?: number;
}

const DEFAULT_PREFIX = 'ext_';
const DEFAULT_BYTE_LENGTH = 24;
const MIN_BYTE_LENGTH = 16;
const MAX_BYTE_LENGTH = 64;

/**
 * Generates a high-entropy `sts:ExternalId` suitable for IAM role trust
 * policies that mitigate confused-deputy attacks.
 *
 * Uses `node:crypto`'s CSPRNG directly so callers do not need a database or
 * third-party ID library. The default 24 bytes provide 192 bits of entropy.
 */
export function generateExternalId(
  options: GenerateExternalIdOptions = {}
): string {
  const prefix = options.prefix ?? DEFAULT_PREFIX;
  const byteLength = options.byteLength ?? DEFAULT_BYTE_LENGTH;

  if (
    !Number.isInteger(byteLength) ||
    byteLength < MIN_BYTE_LENGTH ||
    byteLength > MAX_BYTE_LENGTH
  ) {
    throw new RangeError(
      `byteLength must be an integer between ${MIN_BYTE_LENGTH} and ${MAX_BYTE_LENGTH}`
    );
  }

  const externalId = `${prefix}${randomBytes(byteLength).toString('base64url')}`;
  const validation = validateExternalId(externalId);
  if (!validation.isValid) {
    throw new Error(
      `Generated external ID failed validation: ${validation.errors.join('; ')}`
    );
  }

  return externalId;
}
