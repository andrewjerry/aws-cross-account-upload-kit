import { describe, expect, it } from 'vitest';
import {
  ALLOWLISTED_TEXT_MIME_TYPES,
  DEFAULT_DISALLOWED_EXTENSIONS,
  generateS3Key,
  sanitizeS3KeyValue,
  validateFile,
  validateFileExtension,
  validateFileTypeFromMagicBytes,
  validateFilename,
  validateS3Key,
} from '../src/upload/index.js';

// Minimal valid 1x1 PNG header bytes (PNG signature + IHDR chunk start)
const PNG_BYTES = Uint8Array.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89,
]);

// Minimal JPEG SOI + APP0 header bytes
const JPEG_BYTES = Uint8Array.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46,
  0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
  0x00, 0x01, 0x00, 0x00,
]);

const UNKNOWN_BINARY = Uint8Array.from([
  0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03,
]);

describe('validateFileTypeFromMagicBytes (Fix #1: strict mode default)', () => {
  it('accepts matching PNG magic bytes, MIME type, and extension', async () => {
    const result = await validateFileTypeFromMagicBytes(
      PNG_BYTES,
      'image/png',
      'diagram.png'
    );
    expect(result.valid).toBe(true);
  });

  it('rejects unknown/undetected binary headers by default (strict: true)', async () => {
    const result = await validateFileTypeFromMagicBytes(
      UNKNOWN_BINARY,
      'application/octet-stream',
      'blob.bin'
    );
    expect(result.valid).toBe(false);
    expect(result.code).toBe('UNKNOWN_FILE_TYPE');
  });

  it('allows unknown binary only when caller explicitly sets strict: false', async () => {
    const result = await validateFileTypeFromMagicBytes(
      UNKNOWN_BINARY,
      'application/octet-stream',
      'blob.bin',
      { strict: false }
    );
    expect(result.valid).toBe(true);
  });

  it('rejects cross-subtype MIME mismatches (PNG bytes claimed as image/jpeg)', async () => {
    const result = await validateFileTypeFromMagicBytes(
      PNG_BYTES,
      'image/jpeg',
      'spoofed.jpg'
    );
    expect(result.valid).toBe(false);
    expect(result.code).toBe('FILE_TYPE_MISMATCH');
  });

  it('rejects extension mismatch even when MIME type matches', async () => {
    const result = await validateFileTypeFromMagicBytes(
      PNG_BYTES,
      'image/png',
      'spoofed.jpg'
    );
    expect(result.valid).toBe(false);
    expect(result.code).toBe('FILE_TYPE_MISMATCH');
  });

  it('accepts RFC-standard MIME alias image/jpg for JPEG bytes', async () => {
    const result = await validateFileTypeFromMagicBytes(
      JPEG_BYTES,
      'image/jpg',
      'photo.jpg'
    );
    expect(result.valid).toBe(true);
  });

  it('rejects plain text by default and allows only when allowText: true', async () => {
    const textBytes = new TextEncoder().encode('hello, world\n');

    const strictDefault = await validateFileTypeFromMagicBytes(
      textBytes,
      'text/plain',
      'notes.txt'
    );
    expect(strictDefault.valid).toBe(false);
    expect(strictDefault.code).toBe('UNKNOWN_FILE_TYPE');

    const allowedText = await validateFileTypeFromMagicBytes(
      textBytes,
      'text/plain',
      'notes.txt',
      { allowText: true }
    );
    expect(allowedText.valid).toBe(true);

    // Binary content disguised as text/plain must still fail with allowText: true.
    const binaryAsText = await validateFileTypeFromMagicBytes(
      UNKNOWN_BINARY,
      'text/plain',
      'fake.txt',
      { allowText: true }
    );
    expect(binaryAsText.valid).toBe(false);
  });

  it('enforces allowedTypes allowlist in strict mode', async () => {
    const result = await validateFileTypeFromMagicBytes(
      PNG_BYTES,
      'image/png',
      'diagram.png',
      { allowedTypes: ['application/pdf'] }
    );
    expect(result.valid).toBe(false);
    expect(result.code).toBe('FILE_TYPE_NOT_ALLOWED');
  });
});

describe('generateS3Key (Fix #2: pre-substitution sanitization)', () => {
  const fixedNow = new Date('2026-12-30T12:34:56.000Z');

  it('sanitizes traversal and embedded {Date} inside filename BEFORE substitution', () => {
    const key = generateS3Key(
      '{Date}/{File_Name}',
      '../../{Date}/report final.pdf',
      undefined,
      fixedNow
    );

    expect(key).toBe('2026-12-30/Date_report_final.pdf');
    expect(key).not.toContain('..');
    expect(key).not.toContain('{');
    expect(key).not.toContain('}');
    expect(validateS3Key(key).valid).toBe(true);
  });

  it('prevents second-pass expansion of custom metadata placeholders', () => {
    const key = generateS3Key(
      '{Project_Name}/{Date}/{File_Name}',
      'summary.pdf',
      { project_name: '{Date}/../../escape' },
      fixedNow
    );

    expect(key).toBe('Date_escape/2026-12-30/summary.pdf');
    expect(validateS3Key(key).valid).toBe(true);
  });

  it('does not allow metadata to override built-in {Date} or {File_Name}', () => {
    const key = generateS3Key(
      '{Date}/{File_Name}',
      'report.pdf',
      { date: '1999-01-01', file_name: 'override.exe' },
      fixedNow
    );

    expect(key).toBe('2026-12-30/report.pdf');
  });

  it('sanitizes control characters and backslashes cleanly', () => {
    expect(sanitizeS3KeyValue('..\\secret\u0000file.txt')).toBe('secretfile.txt');
  });
});

describe('validateFile & validateFilename', () => {
  it('flags path traversal, null bytes, and absolute paths', () => {
    expect(validateFilename('../etc/passwd').valid).toBe(false);
    expect(validateFilename('/etc/passwd').valid).toBe(false);
    expect(validateFilename('file\0.png').valid).toBe(false);
    expect(validateFilename('valid-file.png').valid).toBe(true);
  });

  it('rejects spoofed files and disallowed extensions together', async () => {
    const errors = await validateFile(
      PNG_BYTES.byteLength,
      'image/jpeg',
      'malware.exe',
      PNG_BYTES,
      { maxFileSizeBytes: 1024 }
    );
    const codes = errors.map(e => e.code);
    expect(codes).toContain('DISALLOWED_EXTENSION');
    expect(codes).toContain('FILE_TYPE_MISMATCH');
  });

  it('disallows active web/script/wasm extensions by default', () => {
    const blocked = [
      'page.html',
      'page.htm',
      'page.xhtml',
      'icon.svg',
      'shell.php',
      'run.sh',
      'mod.mjs',
      'mod.cjs',
      'bin.wasm',
    ];
    for (const name of blocked) {
      const result = validateFileExtension(name);
      expect(result.valid, `expected ${name} to be blocked`).toBe(false);
      expect(result.code).toBe('DISALLOWED_EXTENSION');
    }
    expect(DEFAULT_DISALLOWED_EXTENSIONS).toContain('.svg');
    expect(DEFAULT_DISALLOWED_EXTENSIONS).toContain('.wasm');
  });

  it('excludes text/xml and application/xml from default allowlisted text MIME types', async () => {
    expect(ALLOWLISTED_TEXT_MIME_TYPES.has('text/xml')).toBe(false);
    expect(ALLOWLISTED_TEXT_MIME_TYPES.has('application/xml')).toBe(false);

    const xmlBytes = new TextEncoder().encode('<root><item>ok</item></root>');
    const textXml = await validateFileTypeFromMagicBytes(
      xmlBytes,
      'text/xml',
      'data.xml',
      { allowText: true }
    );
    expect(textXml.valid).toBe(false);
    expect(textXml.code).toBe('UNKNOWN_FILE_TYPE');

    const appXml = await validateFileTypeFromMagicBytes(
      xmlBytes,
      'application/xml',
      'data.xml',
      { allowText: true }
    );
    expect(appXml.valid).toBe(false);
    expect(appXml.code).toBe('UNKNOWN_FILE_TYPE');
  });
});
