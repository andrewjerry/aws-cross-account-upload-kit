/** Default timeout for AWS STS AssumeRole requests in milliseconds. */
export const STS_TIMEOUT_MS = 10_000;

/** Default timeout for S3 requests in milliseconds. */
export const S3_TIMEOUT_MS = 30_000;

/**
 * Buffer window before temporary credential expiration during which cached
 * credentials are proactively refreshed (5 minutes).
 */
export const CREDENTIAL_REFRESH_BUFFER_MS = 5 * 60 * 1000;

/** Minimum allowed STS AssumeRole duration in seconds (AWS limit). */
export const MIN_ROLE_DURATION_SECONDS = 900;

/** Maximum allowed STS AssumeRole duration in seconds (AWS limit). */
export const MAX_ROLE_DURATION_SECONDS = 43_200;

/** Default STS AssumeRole session duration in seconds (1 hour). */
export const DEFAULT_ROLE_DURATION_SECONDS = 3_600;
