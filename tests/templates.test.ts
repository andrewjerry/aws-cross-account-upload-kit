import { describe, expect, it } from 'vitest';
import { IAMRoleValidationError } from '../src/credentials/errors.js';
import { generateExternalId } from '../src/credentials/external-id.js';
import {
  generateCloudFormationTemplate,
  generateTerraformModule,
} from '../src/templates/index.js';

describe('Template generators (Fix #3: pre-interpolation validation)', () => {
  const validConfig = {
    trustedAccountId: '123456789012',
    roleName: 'ExampleUploadRole',
    bucketName: 'example-upload-bucket',
    externalId: generateExternalId(),
    description: 'Uploads from trusted account',
  };

  it('renders valid CloudFormation JSON with NoEcho ExternalId parameter and no plaintext export', () => {
    const raw = generateCloudFormationTemplate(validConfig);
    expect(raw).not.toContain(validConfig.externalId);

    const parsed = JSON.parse(raw) as {
      Parameters: {
        ExternalId: {
          Type: string;
          NoEcho: boolean;
        };
      };
      Resources: {
        CrossAccountUploadRole: {
          Properties: {
            RoleName: string;
            AssumeRolePolicyDocument: {
              Statement: Array<{
                Principal: { AWS: string };
                Condition: { StringEquals: { 'sts:ExternalId': { Ref: string } } };
              }>;
            };
          };
        };
      };
      Outputs: Record<string, unknown>;
    };

    expect(parsed.Parameters.ExternalId.Type).toBe('String');
    expect(parsed.Parameters.ExternalId.NoEcho).toBe(true);
    expect(parsed.Outputs.ExternalId).toBeUndefined();

    const role = parsed.Resources.CrossAccountUploadRole.Properties;
    expect(role.RoleName).toBe(validConfig.roleName);
    expect(role.AssumeRolePolicyDocument.Statement[0]?.Principal.AWS).toBe(
      'arn:aws:iam::123456789012:root'
    );
    expect(
      role.AssumeRolePolicyDocument.Statement[0]?.Condition.StringEquals[
        'sts:ExternalId'
      ]
    ).toEqual({ Ref: 'ExternalId' });
  });

  it('renders valid Terraform HCL with sensitive external_id and no hardcoded default', () => {
    const hcl = generateTerraformModule(validConfig);
    expect(hcl).toContain('resource "aws_iam_role" "cross_account_upload_role"');
    expect(hcl).toContain('arn:aws:iam::123456789012:root');
    expect(hcl).toContain('sensitive   = true');
    expect(hcl).not.toContain(validConfig.externalId);
    expect(hcl).not.toMatch(/variable "external_id"[\s\S]*?default\s*=/);
  });

  it('rejects HCL/JSON injection attempts via roleName', () => {
    const payloads = [
      'role"\nresource "aws_iam_user" "x" {} #',
      'role/with/path',
      'role${local.secret}',
      'a'.repeat(65),
      'role with spaces',
    ];

    for (const roleName of payloads) {
      expect(() =>
        generateTerraformModule({ ...validConfig, roleName })
      ).toThrow(IAMRoleValidationError);
      expect(() =>
        generateCloudFormationTemplate({ ...validConfig, roleName })
      ).toThrow(IAMRoleValidationError);
    }
  });

  it('rejects invalid bucketName including consecutive dots and IPv4 literals', () => {
    const badBuckets = [
      '192.0.2.10',
      'bad..bucket',
      'UPPER-BUCKET',
      'bucket"\n#inject',
      'ab',
    ];

    for (const bucketName of badBuckets) {
      expect(() =>
        generateTerraformModule({ ...validConfig, bucketName })
      ).toThrow(IAMRoleValidationError);
      expect(() =>
        generateCloudFormationTemplate({ ...validConfig, bucketName })
      ).toThrow(IAMRoleValidationError);
    }
  });

  it('rejects invalid trustedAccountId and low-entropy externalId', () => {
    expect(() =>
      generateTerraformModule({ ...validConfig, trustedAccountId: '1234' })
    ).toThrow(IAMRoleValidationError);

    expect(() =>
      generateCloudFormationTemplate({ ...validConfig, externalId: 'too-short' })
    ).toThrow(IAMRoleValidationError);

    expect(() =>
      generateTerraformModule({
        ...validConfig,
        externalId: 'ext_valid_len_plus"inject',
      })
    ).toThrow(IAMRoleValidationError);
  });

  it('rejects newlines, quotes, backslashes, and ${ in description', () => {
    const badDescriptions = [
      'line1\nline2',
      'line1\rline2',
      'has "double" quotes',
      "has 'single' quotes",
      'has \\backslash',
      'has ${interpolation}',
    ];

    for (const description of badDescriptions) {
      expect(() =>
        generateTerraformModule({ ...validConfig, description })
      ).toThrow(IAMRoleValidationError);
      expect(() =>
        generateCloudFormationTemplate({ ...validConfig, description })
      ).toThrow(IAMRoleValidationError);
    }
  });
});
