import { z } from 'zod';

const CONTROL_CHARS_REGEX = new RegExp(
  `[${String.fromCharCode(0)}-${String.fromCharCode(8)}${String.fromCharCode(11)}${String.fromCharCode(12)}${String.fromCharCode(14)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]`
);

/**
 * S3 key validation schema: non-empty, <= 1024 chars, rejects traversal
 * segments (`..`, `../`, `..\`), absolute paths, null bytes, and control chars.
 */
export const s3KeySchema = z
  .string()
  .min(1, 'S3 key is required')
  .max(1024, 'S3 key must be 1024 characters or less')
  .refine(
    val =>
      !val.includes('../') &&
      !val.includes('..\\') &&
      !val.split('/').includes('..') &&
      !val.split('\\').includes('..'),
    {
      message: 'S3 key cannot contain path traversal segments',
    }
  )
  .refine(val => !val.startsWith('/') && !/^[A-Za-z]:\\/.test(val), {
    message: 'S3 key cannot be an absolute path',
  })
  .refine(val => !val.includes('\0'), {
    message: 'S3 key cannot contain null bytes',
  })
  .refine(val => !CONTROL_CHARS_REGEX.test(val), {
    message: 'S3 key cannot contain control characters',
  });

export const emailSchema = z
  .string()
  .email('Must be a valid email address')
  .max(255, 'Email must be 255 characters or less')
  .toLowerCase()
  .trim();

export const webhookUrlSchema = z
  .string()
  .url('Must be a valid URL')
  .max(2048, 'URL must be 2048 characters or less')
  .refine(
    val => {
      try {
        const url = new URL(val);
        return url.protocol === 'http:' || url.protocol === 'https:';
      } catch {
        return false;
      }
    },
    {
      message: 'URL must use http or https protocol',
    }
  );

export const formResponsesSchema: z.ZodType<Record<string, unknown>> = z
  .record(z.unknown())
  .refine(val => JSON.stringify(val).length <= 100 * 1024, {
    message: 'Form responses exceed maximum size limit',
  })
  .refine(val => Object.keys(val).every(key => key.length <= 255), {
    message: 'Form field names must be 255 characters or less',
  });
