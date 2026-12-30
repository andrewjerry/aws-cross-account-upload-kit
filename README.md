# aws-cross-account-upload-kit

[![CI](https://github.com/andrewjerry/aws-cross-account-upload-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/aws-cross-account-upload-kit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/aws-cross-account-upload-kit)](https://github.com/andrewjerry/aws-cross-account-upload-kit/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

A toolkit for confused-deputy-safe AWS STS cross-account S3 uploads: `ExternalId`-scoped IAM templates, buffer-aware credential caching, strict magic-byte validation, and pre-substitution S3 key sanitization.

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

## Subpath exports

- `aws-cross-account-upload-kit` (`.`): full public API
- `aws-cross-account-upload-kit/credentials` (`./credentials`): `ExternalId` generation, IAM ARN/role validation, STS credential caching, and permission checks
- `aws-cross-account-upload-kit/templates` (`./templates`): CloudFormation JSON and Terraform HCL generators
- `aws-cross-account-upload-kit/upload` (`./upload`): magic-byte validation, extension checks, S3 key sanitization, and presigned `PutObject` helpers
- `aws-cross-account-upload-kit/cors` (`./cors`): explicit-origin S3 CORS policy builder

## What's included

- Generates CSPRNG `sts:ExternalId` tokens, validates IAM role ARNs/names/buckets/account IDs, caches temporary STS credentials with proactive expiration buffering, and smoke-tests multipart upload permissions.
- Renders least-privilege Terraform HCL and CloudFormation JSON upload role templates after strict pre-interpolation validation. CloudFormation accepts `ExternalId` as a `NoEcho: true` parameter with no plaintext output export; Terraform marks `external_id` as `sensitive = true` with no hardcoded default so it's supplied via `TF_VAR_external_id`.
- Validates uploaded files with strict-by-default magic-byte inspection, blocks active web/script/wasm extensions (`.html`, `.htm`, `.xhtml`, `.svg`, `.php`, `.sh`, `.mjs`, `.cjs`, `.wasm`), sanitizes S3 key template variables before single-pass substitution, builds explicit-origin S3 CORS policies, and signs bounded `PutObject` URLs.

Long-lived AWS key storage, databases, malware scanning, media transcoding, and account provisioning are out of scope.

## Design notes

- **Fail-closed magic bytes:** `validateFileTypeFromMagicBytes` defaults to `strict: true`, rejecting undetected binary headers, detector errors, and cross-subtype MIME mismatches (only RFC-standard aliases such as `image/jpg` -> `image/jpeg` are normalized). Plain-text formats (`text/plain`, `text/csv`, `text/markdown`, `application/json`) are accepted only when `allowText: true` is passed and no binary control bytes are present. XML MIME types are excluded by default.
- **Single-pass key substitution:** `generateS3Key` sanitizes `{File_Name}`, `{File_Extension}`, and custom metadata values before substituting into the template in a single regex pass, preventing path traversal and second-pass placeholder expansion, then re-validates the final key with `validateS3Key`.
- **Pre-interpolation IAM validation:** Both template generators reject malformed `roleName`, `bucketName` (including `..` and IPv4 literals), `trustedAccountId`, `externalId`, and unsafe `description` characters (newlines, quotes, backslashes, `${`) before rendering HCL or JSON.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
