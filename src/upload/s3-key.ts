import { validateS3Key, type ValidationResult } from './input-validation.js';

const CONTROL_CHARS_REGEX = new RegExp(
  `[${String.fromCharCode(0)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]`,
  'g'
);

const MAX_S3_KEY_LENGTH = 1024;
const MAX_KEY_VALUE_LENGTH = 255;

/**
 * Sanitizes an individual template variable value before S3 key substitution.
 * Strips path traversal sequences, control characters, slashes, and braces
 * so user-controlled values cannot escape prefixes or introduce placeholders.
 */
export function sanitizeS3KeyValue(value: string): string {
  if (!value || typeof value !== 'string') {
    return '';
  }

  let sanitized = value
    .replace(/\.\.\//g, '')
    .replace(/\.\.\\/g, '')
    .replace(/\.\./g, '')
    .replace(CONTROL_CHARS_REGEX, '')
    .replace(/[\\{}^%`\]">[~<#|&/]/g, '_')
    .replace(/\s+/g, '_')
    .replace(/_{2,}/g, '_')
    .replace(/^[_.\s]+|[_.\s]+$/g, '');

  sanitized = sanitized.replace(/^\/+/, '').replace(/^[A-Za-z]:\\/, '');

  if (sanitized.length > MAX_KEY_VALUE_LENGTH) {
    sanitized = sanitized.slice(0, MAX_KEY_VALUE_LENGTH);
  }

  return sanitized;
}

export function validateS3KeySecurity(key: string): ValidationResult {
  return validateS3Key(key);
}

/**
 * Generates an S3 object key from a path template using single-pass
 * substitution with pre-sanitized variables.
 *
 * Pre-sanitizing `{File_Name}`, `{File_Extension}`, and custom metadata values
 * before a single regex pass prevents both path traversal (`../../secret.txt`)
 * and second-pass template expansion (e.g., `{Date}` embedded in a filename).
 */
export function generateS3Key(
  template: string,
  filename: string,
  metadata?: Record<string, unknown>,
  now: Date = new Date()
): string {
  const sanitizedFilename = sanitizeS3KeyValue(filename) || 'file';
  const rawExtension = sanitizedFilename.includes('.')
    ? (sanitizedFilename.split('.').pop() ?? '')
    : '';
  const sanitizedExtension = rawExtension.replace(/[^A-Za-z0-9]/g, '').slice(0, 20);

  const date = now.toISOString().split('T')[0] ?? '';
  const time = now.toISOString().split('T')[1]?.slice(0, 8).replace(/:/g, '-') ?? '';

  const variables = new Map<string, string>([
    ['Date', date],
    ['Time', time],
    ['File_Name', sanitizedFilename],
    ['File_Extension', sanitizedExtension],
  ]);

  if (metadata) {
    for (const [field, value] of Object.entries(metadata)) {
      const titleCase = field
        .split('_')
        .map(word => word.charAt(0).toUpperCase() + word.slice(1))
        .join('_');

      // Built-in variables cannot be overridden by untrusted metadata.
      if (variables.has(titleCase)) {
        continue;
      }

      const sanitizedValue =
        value === '' || value === null || value === undefined
          ? ''
          : sanitizeS3KeyValue(String(value));
      variables.set(titleCase, sanitizedValue);
    }
  }

  // Single-pass substitution prevents injected `{Placeholder}` text from expanding.
  let key = template.replace(/{([^}]+)}/g, (_match, token: string) => {
    return variables.get(token) ?? '';
  });

  // Normalize slashes and trim leading/trailing separators.
  key = key.replace(/\/{2,}/g, '/').replace(/^\/+|\/+$/g, '');

  if (!key) {
    key = sanitizedFilename;
  }

  if (key.length > MAX_S3_KEY_LENGTH) {
    const maxBaseLength = sanitizedExtension
      ? MAX_S3_KEY_LENGTH - sanitizedExtension.length - 1
      : MAX_S3_KEY_LENGTH;
    const base = key.slice(0, maxBaseLength);
    key = sanitizedExtension ? `${base}.${sanitizedExtension}` : base;
  }

  const validation = validateS3Key(key);
  if (!validation.valid) {
    return validateS3Key(sanitizedFilename).valid ? sanitizedFilename : 'file';
  }

  return key;
}
