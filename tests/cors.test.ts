import { describe, expect, it } from 'vitest';
import {
  generateCorsPolicy,
  isValidCorsOrigin,
  validateCorsConfiguration,
} from '../src/cors/index.js';

describe('CORS configuration', () => {
  it('generates a valid policy from explicit HTTPS origins', () => {
    const policy = generateCorsPolicy({
      allowedOrigins: [
        'https://uploads.example.com',
        'https://*.example.com',
        'https://uploads.example.com',
      ],
    });

    expect(policy.CORSRules).toHaveLength(1);
    expect(policy.CORSRules[0]?.AllowedOrigins).toEqual([
      'https://uploads.example.com',
      'https://*.example.com',
    ]);
    expect(validateCorsConfiguration(policy)).toBe(true);
  });

  it('requires explicit non-empty allowedOrigins', () => {
    expect(() => generateCorsPolicy({ allowedOrigins: [] })).toThrow();
  });

  it('rejects wildcard "*", http://, paths, queries, and credentials in origins', () => {
    const invalidOrigins = [
      '*',
      'http://uploads.example.com',
      'https://uploads.example.com/path',
      'https://uploads.example.com?foo=bar',
      'https://uploads.example.com#frag',
      ['https://', 'user', ':', 'pass', '@uploads.example.com'].join(''),
      'https://*.*.example.com',
      'https://*.com',
      'https://example.com ',
      '',
    ];

    for (const origin of invalidOrigins) {
      expect(isValidCorsOrigin(origin)).toBe(false);
      expect(() =>
        generateCorsPolicy({ allowedOrigins: [origin] })
      ).toThrow();
    }
  });

  it('rejects wildcard-only AllowedOrigins in validateCorsConfiguration', () => {
    expect(
      validateCorsConfiguration({
        CORSRules: [
          {
            AllowedHeaders: ['*'],
            AllowedMethods: ['PUT'],
            AllowedOrigins: ['*'],
            ExposeHeaders: ['ETag'],
            MaxAgeSeconds: 3600,
          },
        ],
      })
    ).toBe(false);
  });
});
