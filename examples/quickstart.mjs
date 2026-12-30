import {
  generateCloudFormationTemplate,
  generateCorsPolicy,
  generateExternalId,
  generateS3Key,
  generateTerraformModule,
  validateFileTypeFromMagicBytes,
} from '../dist/index.js';

const externalId = generateExternalId();

const templateConfig = {
  trustedAccountId: '123456789012',
  roleName: 'ExampleUploadRole',
  bucketName: 'example-uploads-bucket',
  externalId,
  description: 'Cross-account S3 upload role',
};

const terraformHcl = generateTerraformModule(templateConfig);
const cloudFormationJson = JSON.parse(
  generateCloudFormationTemplate(templateConfig)
);
const corsPolicy = generateCorsPolicy({
  allowedOrigins: ['https://uploads.example.com'],
});

const sanitizedKey = generateS3Key(
  '{Date}/{File_Name}',
  '../../{Date}/report final.pdf',
  undefined,
  new Date('2026-12-30T00:00:00.000Z')
);

const pngBytes = Uint8Array.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89,
]);

const validPng = await validateFileTypeFromMagicBytes(
  pngBytes,
  'image/png',
  'diagram.png'
);
const spoofedPng = await validateFileTypeFromMagicBytes(
  pngBytes,
  'image/jpeg',
  'spoofed.jpg'
);

console.log('externalId:', externalId);
console.log('terraform.hasRole:', terraformHcl.includes('resource "aws_iam_role" "cross_account_upload_role"'));
console.log('cloudformation.version:', cloudFormationJson.AWSTemplateFormatVersion);
console.log('cors.origins:', corsPolicy.CORSRules[0].AllowedOrigins.join(', '));
console.log('sanitizedKey:', sanitizedKey);
console.log('magicBytes.validPng:', validPng.valid);
console.log('magicBytes.spoofedPng:', spoofedPng.valid, spoofedPng.code);
