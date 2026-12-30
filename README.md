# aws-cross-account-upload-kit

Confused-deputy-safe AWS STS cross-account S3 upload IAM kit with magic-byte validation and key sanitization.

**Target format:** TypeScript / npm package + Terraform & CloudFormation generators

## Planned Capabilities

- STS `AssumeRole` with unique ULID-based `sts:ExternalId` trust conditions
- Least-privilege IAM template generators scoped strictly to multipart upload actions
- Live STS assumption and S3 permission smoke tester with buffer-aware credential caching
- Magic-byte MIME/extension verification and S3 key traversal/control-char sanitization

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
