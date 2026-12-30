import type {
  AWSCredentials,
  CachedCredentials,
  CredentialProvider,
} from './types.js';
import {
  CREDENTIAL_REFRESH_BUFFER_MS,
  DEFAULT_ROLE_DURATION_SECONDS,
} from './config.js';

export interface CredentialCacheOptions {
  /** Refresh credentials when they expire within this window (ms). */
  refreshBufferMs?: number;
  /** Clock function, injectable for deterministic testing. */
  now?: () => number;
}

/**
 * In-memory cache for temporary STS credentials with proactive refresh before
 * expiration. Entries are evicted on refresh failure so the next call retries.
 */
export class CredentialCache {
  private readonly cache = new Map<string, CachedCredentials>();
  private readonly refreshBufferMs: number;
  private readonly now: () => number;

  constructor(options: CredentialCacheOptions = {}) {
    this.refreshBufferMs =
      options.refreshBufferMs ?? CREDENTIAL_REFRESH_BUFFER_MS;
    this.now = options.now ?? (() => Date.now());
  }

  async get(
    key: string,
    provider: CredentialProvider
  ): Promise<AWSCredentials> {
    const cached = this.cache.get(key);
    if (cached && this.isValid(cached)) {
      return cached.credentials;
    }

    try {
      const credentials = await provider.getCredentials();
      const expiration =
        credentials.expiration?.getTime() ??
        this.now() + DEFAULT_ROLE_DURATION_SECONDS * 1000;

      this.cache.set(key, {
        credentials,
        expiration,
      });

      return credentials;
    } catch (error) {
      this.cache.delete(key);
      throw error;
    }
  }

  private isValid(cached: CachedCredentials): boolean {
    return cached.expiration > this.now() + this.refreshBufferMs;
  }

  clear(key: string): void {
    this.cache.delete(key);
  }

  clearAll(): void {
    this.cache.clear();
  }
}

export const credentialCache = new CredentialCache();
