# aws-cross-account-upload-kit

[![CI](https://github.com/andrewjerry/aws-cross-account-upload-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/aws-cross-account-upload-kit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/aws-cross-account-upload-kit?include_prereleases)](https://github.com/andrewjerry/aws-cross-account-upload-kit/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-green.svg)](package.json)

Provides confused-deputy-safe AWS STS cross-account S3 upload primitives: `ExternalId`-scoped IAM templates, buffer-aware credential caching, strict magic-byte validation, and pre-substitution S3 key sanitization.

## Quickstart

```bash
npm install aws-cross-account-upload-kit
```

```js
import {
  generateExternalId,
  generateTerraformModule,
  generateS3Key,
  validateFileTypeFromMagicBytes,
} from 'aws-cross-account-upload-kit';

const externalId = generateExternalId();
const tf = generateTerraformModule({
  trustedAccountId: '123456789012',
  roleName: 'ExampleUploadRole',
  bucketName: 'example-uploads-bucket',
  externalId,
});
const key = generateS3Key('{Date}/{File_Name}', '../../{Date}/report final.pdf');
const check = await validateFileTypeFromMagicBytes(pngBytes, 'image/jpeg', 'spoofed.jpg');
```

Verified output from `npm run quickstart`:

```text
externalId: ext_gqsfxhti4eVY4mUyQMYCgzHkEIwQ4Fss
terraform.hasRole: true
cloudformation.version: 2010-09-09
cors.origins: https://uploads.example.com
sanitizedKey: 2026-12-30/Date_report_final.pdf
magicBytes.validPng: true
magicBytes.spoofedPng: false FILE_TYPE_MISMATCH
```

## Scope & Non-Goals

**Does:**
- Generates CSPRNG `sts:ExternalId` tokens, validates IAM role ARNs/names/buckets/account IDs, caches temporary STS credentials with proactive expiration buffering, and smoke-tests multipart upload permissions.
- Renders least-privilege Terraform HCL and CloudFormation JSON upload role templates after strict pre-interpolation validation of all parameters.
- Validates uploaded files with strict-by-default magic-byte inspection, sanitizes S3 key template variables before single-pass substitution, builds explicit-origin S3 CORS policies, and signs bounded `PutObject` URLs.

**Does not:**
- Does not store long-lived AWS access keys, manage databases, or read environment variables implicitly for account IDs or CORS origins.
- Does not perform antivirus/malware scanning, deep media transcoding, or full object-part uploads during permission checks.
- Does not deploy cloud infrastructure or mutate AWS accounts on your behalf.

## Design Notes

- **Fail-closed magic bytes:** `validateFileTypeFromMagicBytes` defaults to `strict: true`, rejecting undetected binary headers, detector errors, and cross-subtype MIME mismatches (only RFC-standard aliases such as `image/jpg` → `image/jpeg` are normalized). Plain-text formats are accepted only when `allowText: true` is explicitly passed and no binary control bytes are present.
- **Single-pass key substitution:** `generateS3Key` sanitizes `{File_Name}`, `{File_Extension}`, and custom metadata values before substituting into the template in a single regex pass, preventing path traversal and second-pass placeholder expansion, then re-validates the final key with `validateS3Key`.
- **Pre-interpolation IAM validation:** Both template generators reject malformed `roleName`, `bucketName` (including `..` and IPv4 literals), `trustedAccountId`, `externalId`, and unsafe `description` characters (newlines, quotes, backslashes, `${`) before rendering HCL or JSON.

## Status

Active v0.x — APIs may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE).
