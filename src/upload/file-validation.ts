import { fileTypeFromBuffer } from 'file-type';
import type { ValidationResult } from './input-validation.js';

export interface FileRestrictions {
  maxFileSizeBytes?: number | bigint | null;
  allowedFileTypes?: string[] | null;
  disallowedExtensions?: string[] | null;
  /** Enforce strict magic-byte verification (default: `true`). */
  strictMagicBytes?: boolean;
  /** Allow explicitly allowlisted plain-text formats when magic bytes are absent (default: `false`). */
  allowText?: boolean;
}

export interface MagicByteValidationOptions {
  /** Optional MIME allowlist (exact MIME types or `type/*` wildcards). */
  allowedTypes?: string[] | null;
  /**
   * When `true` (default), rejects undetected binary headers, cross-subtype
   * MIME mismatches, and detector errors (fail-closed).
   */
  strict?: boolean;
  /**
   * When `true`, allows plain-text MIME types in `ALLOWLISTED_TEXT_MIME_TYPES`
   * if the buffer contains no null bytes or binary control characters.
   */
  allowText?: boolean;
}

/** Default maximum file size: 5 TiB (AWS S3 single-object limit). */
export const DEFAULT_MAX_FILE_SIZE_BYTES = 5n * 1024n ** 4n;

export const DEFAULT_DISALLOWED_EXTENSIONS = [
  '.exe',
  '.bat',
  '.cmd',
  '.com',
  '.pif',
  '.scr',
  '.vbs',
  '.js',
  '.html',
  '.htm',
  '.xhtml',
  '.svg',
  '.php',
  '.sh',
  '.mjs',
  '.cjs',
  '.wasm',
];

/**
 * RFC-standard or widely registered MIME aliases normalized before comparison.
 * Cross-subtype mismatches (e.g., `image/png` vs `image/jpeg`) are rejected.
 */
const MIME_ALIASES: Record<string, string> = {
  'image/jpg': 'image/jpeg',
  'image/pjpeg': 'image/jpeg',
  'image/x-png': 'image/png',
  'audio/mp3': 'audio/mpeg',
  'audio/x-wav': 'audio/wav',
  'audio/wave': 'audio/wav',
  'application/x-pdf': 'application/pdf',
  'application/x-zip-compressed': 'application/zip',
  'application/x-gzip': 'application/gzip',
};

const EXTENSION_ALIASES: Record<string, string> = {
  '.jpeg': '.jpg',
  '.tiff': '.tif',
  '.html': '.htm',
};

export const ALLOWLISTED_TEXT_MIME_TYPES = new Set([
  'text/plain',
  'text/csv',
  'text/markdown',
  'application/json',
]);

function normalizeMimeType(mime: string): string {
  const base = mime.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  return MIME_ALIASES[base] ?? base;
}

function getFileExtension(filename: string): string {
  const lastDot = filename.lastIndexOf('.');
  if (lastDot === -1 || lastDot === filename.length - 1) {
    return '';
  }
  return filename.slice(lastDot).toLowerCase();
}

function normalizeExtension(ext: string): string {
  const lower = ext.toLowerCase();
  return EXTENSION_ALIASES[lower] ?? lower;
}

function isLikelyPlainText(buffer: Uint8Array): boolean {
  for (let i = 0; i < buffer.length; i++) {
    const byte = buffer[i]!;
    // Reject null bytes and ASCII control characters outside tab/LF/CR.
    if (byte === 0 || (byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d)) {
      return false;
    }
  }
  return true;
}

function isMimeAllowed(mime: string, allowedTypes?: string[] | null): boolean {
  if (!allowedTypes || allowedTypes.length === 0) {
    return true;
  }

  const normalized = normalizeMimeType(mime);
  return allowedTypes.some(entry => {
    const allowed = normalizeMimeType(entry);
    if (allowed === normalized) {
      return true;
    }
    if (allowed.endsWith('/*')) {
      return normalized.startsWith(allowed.slice(0, -1));
    }
    return false;
  });
}

export function validateFileSize(
  fileSize: number | bigint,
  maxSize: number | bigint | null | undefined
): ValidationResult {
  const fileSizeBigInt = BigInt(fileSize);
  if (fileSizeBigInt < 0n) {
    return {
      valid: false,
      error: 'File size cannot be negative',
      code: 'INVALID_FILE_SIZE',
    };
  }

  const maxSizeBigInt =
    maxSize === null || maxSize === undefined
      ? DEFAULT_MAX_FILE_SIZE_BYTES
      : BigInt(maxSize);

  if (fileSizeBigInt > maxSizeBigInt) {
    const maxSizeMB = Number(maxSizeBigInt) / (1024 * 1024);
    const maxSizeGB = maxSizeMB / 1024;
    const maxSizeTB = maxSizeGB / 1024;

    const maxSizeDisplay =
      maxSizeTB >= 1
        ? `${maxSizeTB.toFixed(2)} TB`
        : maxSizeGB >= 1
          ? `${maxSizeGB.toFixed(2)} GB`
          : `${maxSizeMB.toFixed(2)} MB`;

    return {
      valid: false,
      error: `File size exceeds maximum allowed size of ${maxSizeDisplay}`,
      code: 'FILE_TOO_LARGE',
    };
  }

  return { valid: true };
}

/**
 * Validates file content against its claimed MIME type and extension using
 * magic-byte inspection.
 *
 * Defaults to `strict: true`:
 * - Unknown/undetected binary headers are rejected unless `allowText: true`
 *   matches an allowlisted text MIME type and the bytes look like plain text.
 * - Cross-subtype MIME mismatches (e.g., PNG bytes claimed as `image/jpeg`)
 *   are rejected; only RFC-standard aliases in `MIME_ALIASES` are accepted.
 * - Detector exceptions fail closed.
 */
export async function validateFileTypeFromMagicBytes(
  buffer: Uint8Array | ArrayBuffer,
  claimedContentType: string,
  claimedExtension: string,
  options: MagicByteValidationOptions = {}
): Promise<ValidationResult> {
  const strict = options.strict ?? true;
  const allowText = options.allowText ?? false;
  const allowedTypes = options.allowedTypes ?? null;
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const normalizedClaimedMime = normalizeMimeType(claimedContentType);

  try {
    const detectedType = await fileTypeFromBuffer(bytes);

    if (!detectedType) {
      if (
        allowText &&
        ALLOWLISTED_TEXT_MIME_TYPES.has(normalizedClaimedMime) &&
        isLikelyPlainText(bytes)
      ) {
        if (!isMimeAllowed(normalizedClaimedMime, allowedTypes)) {
          return {
            valid: false,
            error: `File type ${normalizedClaimedMime} is not allowed`,
            code: 'FILE_TYPE_NOT_ALLOWED',
          };
        }
        return { valid: true };
      }

      if (strict) {
        return {
          valid: false,
          error:
            'Unable to verify file type from magic bytes. Unknown or unsupported binary headers are rejected in strict mode.',
          code: 'UNKNOWN_FILE_TYPE',
        };
      }

      return { valid: true };
    }

    const detectedExt = `.${detectedType.ext}`;
    const detectedMime = normalizeMimeType(detectedType.mime);
    const normalizedClaimedExt = getFileExtension(claimedExtension);

    const extensionMatches =
      normalizedClaimedExt === ''
        ? !strict
        : normalizeExtension(normalizedClaimedExt) ===
          normalizeExtension(detectedExt);

    const mimeMatches =
      normalizedClaimedMime === ''
        ? !strict
        : normalizedClaimedMime === detectedMime;

    if (!extensionMatches || !mimeMatches) {
      return {
        valid: false,
        error: `File type mismatch detected. File appears to be ${detectedMime} (${detectedExt}) but was claimed as ${claimedContentType} (${normalizedClaimedExt}).`,
        code: 'FILE_TYPE_MISMATCH',
      };
    }

    if (!isMimeAllowed(detectedMime, allowedTypes)) {
      return {
        valid: false,
        error: `File type ${detectedMime} is not allowed. Allowed types: ${allowedTypes?.join(', ')}`,
        code: 'FILE_TYPE_NOT_ALLOWED',
      };
    }

    return { valid: true };
  } catch (error) {
    if (strict) {
      return {
        valid: false,
        error:
          error instanceof Error
            ? `Failed to inspect file magic bytes: ${error.message}`
            : 'Failed to inspect file magic bytes',
        code: 'FILE_TYPE_DETECTION_ERROR',
      };
    }

    return { valid: true };
  }
}

export function validateFileExtension(
  filename: string,
  disallowedExtensions?: string[] | null
): ValidationResult {
  const extensions =
    disallowedExtensions && disallowedExtensions.length > 0
      ? disallowedExtensions
      : DEFAULT_DISALLOWED_EXTENSIONS;

  const extension = getFileExtension(filename);
  if (!extension) {
    return { valid: true };
  }

  const normalizedExtensions = extensions.map(ext =>
    ext.toLowerCase().startsWith('.')
      ? ext.toLowerCase()
      : `.${ext.toLowerCase()}`
  );

  if (normalizedExtensions.includes(extension)) {
    return {
      valid: false,
      error: `File extension ${extension} is not allowed`,
      code: 'DISALLOWED_EXTENSION',
    };
  }

  return { valid: true };
}

export function validateFilename(filename: string): ValidationResult {
  if (!filename || typeof filename !== 'string') {
    return {
      valid: false,
      error: 'Filename is required',
      code: 'INVALID_FILENAME',
    };
  }

  if (filename.includes('../') || filename.includes('..\\')) {
    return {
      valid: false,
      error: 'Filename contains path traversal characters (../)',
      code: 'INVALID_FILENAME',
    };
  }

  if (filename.includes('\0')) {
    return {
      valid: false,
      error: 'Filename contains null bytes',
      code: 'INVALID_FILENAME',
    };
  }

  const controlChars = new RegExp(
    `[${String.fromCharCode(0)}-${String.fromCharCode(8)}${String.fromCharCode(11)}${String.fromCharCode(12)}${String.fromCharCode(14)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]`
  );
  if (controlChars.test(filename)) {
    return {
      valid: false,
      error: 'Filename contains invalid control characters',
      code: 'INVALID_FILENAME',
    };
  }

  if (filename.startsWith('/') || /^[A-Za-z]:\\/.test(filename)) {
    return {
      valid: false,
      error: 'Filename cannot be an absolute path',
      code: 'INVALID_FILENAME',
    };
  }

  if (filename.length > 255) {
    return {
      valid: false,
      error: 'Filename exceeds maximum length of 255 characters',
      code: 'INVALID_FILENAME',
    };
  }

  return { valid: true };
}

export async function validateFile(
  fileSize: number | bigint,
  contentType: string,
  filename: string,
  fileBuffer: Uint8Array | ArrayBuffer,
  restrictions: FileRestrictions = {}
): Promise<ValidationResult[]> {
  const errors: ValidationResult[] = [];

  const sizeResult = validateFileSize(
    fileSize,
    restrictions.maxFileSizeBytes ?? null
  );
  if (!sizeResult.valid) {
    errors.push(sizeResult);
  }

  const filenameResult = validateFilename(filename);
  if (!filenameResult.valid) {
    errors.push(filenameResult);
  }

  const extensionResult = validateFileExtension(
    filename,
    restrictions.disallowedExtensions
  );
  if (!extensionResult.valid) {
    errors.push(extensionResult);
  }

  const magicBytesResult = await validateFileTypeFromMagicBytes(
    fileBuffer,
    contentType,
    filename,
    {
      allowedTypes: restrictions.allowedFileTypes,
      strict: restrictions.strictMagicBytes ?? true,
      allowText: restrictions.allowText ?? false,
    }
  );
  if (!magicBytesResult.valid) {
    errors.push(magicBytesResult);
  }

  return errors;
}
