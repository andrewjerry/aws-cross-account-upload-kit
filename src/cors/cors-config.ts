export interface CORSRule {
  AllowedHeaders: string[];
  AllowedMethods: string[];
  AllowedOrigins: string[];
  ExposeHeaders: string[];
  MaxAgeSeconds: number;
}

export interface CORSConfiguration {
  CORSRules: CORSRule[];
}

export interface CorsPolicyOptions {
  /**
   * Explicit list of allowed HTTPS origins (e.g., `["https://uploads.example.com"]`
   * or `["https://*.example.com"]`). Bare `"*"` and non-HTTPS origins are rejected.
   */
  allowedOrigins: string[];
  allowedHeaders?: string[];
  allowedMethods?: string[];
  exposeHeaders?: string[];
  maxAgeSeconds?: number;
}

const DEFAULT_HEADERS = ['*'];
const DEFAULT_METHODS = ['PUT', 'POST', 'GET', 'HEAD'];
const DEFAULT_EXPOSE_HEADERS = ['ETag', 'x-amz-request-id'];
const DEFAULT_MAX_AGE_SECONDS = 3600;

/**
 * Validates a single CORS origin entry. Allows exact `https://host[:port]`
 * origins or a single leading subdomain wildcard (`https://*.example.com`).
 */
export function isValidCorsOrigin(origin: string): boolean {
  if (!origin || typeof origin !== 'string') {
    return false;
  }

  const trimmed = origin.trim();
  if (trimmed !== origin || trimmed === '*' || /\s/.test(trimmed)) {
    return false;
  }

  if (!trimmed.startsWith('https://')) {
    return false;
  }

  // Normalize a leading wildcard subdomain so `new URL()` can validate host/port/path.
  const withoutScheme = trimmed.slice('https://'.length);
  if (withoutScheme.includes('/') || withoutScheme.includes('?') || withoutScheme.includes('#') || withoutScheme.includes('@')) {
    return false;
  }

  let hostToValidate = withoutScheme;
  if (hostToValidate.startsWith('*.')) {
    hostToValidate = hostToValidate.slice(2);
    // Reject nested wildcards (e.g. `https://*.*.example.com`) or empty/TLD-only wildcards.
    if (hostToValidate.includes('*') || !hostToValidate.includes('.')) {
      return false;
    }
  } else if (hostToValidate.includes('*')) {
    return false;
  }

  try {
    const parsed = new URL(`https://${hostToValidate}`);
    return (
      parsed.protocol === 'https:' &&
      parsed.hostname.length > 0 &&
      parsed.pathname === '/' &&
      parsed.search === '' &&
      parsed.hash === '' &&
      parsed.username === '' &&
      parsed.password === ''
    );
  } catch {
    return false;
  }
}

/**
 * Generates an S3 `PutBucketCorsCommand`-compatible CORS configuration using
 * caller-supplied HTTPS origins. Throws if `allowedOrigins` is empty or
 * contains any invalid or wildcard-only origin.
 */
export function generateCorsPolicy(
  options: CorsPolicyOptions
): CORSConfiguration {
  if (!options || !Array.isArray(options.allowedOrigins) || options.allowedOrigins.length === 0) {
    throw new Error('allowedOrigins must be a non-empty array of HTTPS origins');
  }

  const deduplicated: string[] = [];
  for (const origin of options.allowedOrigins) {
    if (!isValidCorsOrigin(origin)) {
      throw new Error(
        `Invalid CORS origin "${String(origin)}". Origins must be explicit https:// origins (bare "*" and paths are rejected).`
      );
    }
    if (!deduplicated.includes(origin)) {
      deduplicated.push(origin);
    }
  }

  const maxAgeSeconds = options.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS;
  if (!Number.isInteger(maxAgeSeconds) || maxAgeSeconds < 0) {
    throw new RangeError('maxAgeSeconds must be a non-negative integer');
  }

  const allowedMethods = options.allowedMethods ?? DEFAULT_METHODS;
  if (!Array.isArray(allowedMethods) || allowedMethods.length === 0) {
    throw new Error('allowedMethods must be a non-empty array');
  }

  return {
    CORSRules: [
      {
        AllowedHeaders: options.allowedHeaders ?? [...DEFAULT_HEADERS],
        AllowedMethods: [...allowedMethods],
        AllowedOrigins: deduplicated,
        ExposeHeaders: options.exposeHeaders ?? [...DEFAULT_EXPOSE_HEADERS],
        MaxAgeSeconds: maxAgeSeconds,
      },
    ],
  };
}

export function validateCorsConfiguration(
  config: unknown
): config is CORSConfiguration {
  if (!config || typeof config !== 'object') {
    return false;
  }

  const corsConfig = config as Partial<CORSConfiguration>;
  if (!Array.isArray(corsConfig.CORSRules) || corsConfig.CORSRules.length === 0) {
    return false;
  }

  for (const rule of corsConfig.CORSRules) {
    if (
      !rule ||
      !Array.isArray(rule.AllowedHeaders) ||
      !Array.isArray(rule.AllowedMethods) ||
      !Array.isArray(rule.AllowedOrigins) ||
      !Array.isArray(rule.ExposeHeaders) ||
      typeof rule.MaxAgeSeconds !== 'number' ||
      !Number.isInteger(rule.MaxAgeSeconds) ||
      rule.MaxAgeSeconds < 0
    ) {
      return false;
    }

    if (rule.AllowedMethods.length === 0 || rule.AllowedOrigins.length === 0) {
      return false;
    }

    if (!rule.AllowedOrigins.every(origin => isValidCorsOrigin(origin))) {
      return false;
    }
  }

  return true;
}
