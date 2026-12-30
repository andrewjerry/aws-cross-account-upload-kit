import {
  assertValidTemplateConfig,
  type TemplateConfig,
} from './validation.js';

export type CloudFormationConfig = TemplateConfig;

/**
 * Generates a least-privilege CloudFormation JSON template for cross-account
 * S3 multipart uploads protected by a required `sts:ExternalId` condition.
 */
export function generateCloudFormationTemplate(
  config: CloudFormationConfig
): string {
  assertValidTemplateConfig(config);

  const roleDescription =
    config.description ||
    `IAM role for cross-account uploads to ${config.bucketName}`;

  const template = {
    AWSTemplateFormatVersion: '2010-09-09',
    Description: `Cross-account IAM role and upload policy for S3 bucket ${config.bucketName}`,
    Parameters: {
      BucketName: {
        Type: 'String',
        Default: config.bucketName,
        Description: 'S3 bucket name for file uploads',
      },
    },
    Resources: {
      CrossAccountUploadRole: {
        Type: 'AWS::IAM::Role',
        Properties: {
          RoleName: config.roleName,
          Description: roleDescription,
          AssumeRolePolicyDocument: {
            Version: '2012-10-17',
            Statement: [
              {
                Effect: 'Allow',
                Principal: {
                  AWS: `arn:aws:iam::${config.trustedAccountId}:root`,
                },
                Action: 'sts:AssumeRole',
                Condition: {
                  StringEquals: {
                    'sts:ExternalId': config.externalId,
                  },
                },
              },
            ],
          },
          Policies: [
            {
              PolicyName: 'CrossAccountS3UploadPolicy',
              PolicyDocument: {
                Version: '2012-10-17',
                Statement: [
                  {
                    Effect: 'Allow',
                    Action: [
                      's3:PutObject',
                      's3:CreateMultipartUpload',
                      's3:CompleteMultipartUpload',
                      's3:AbortMultipartUpload',
                      's3:ListMultipartUploadParts',
                    ],
                    Resource: {
                      'Fn::Sub': 'arn:aws:s3:::${BucketName}/*',
                    },
                  },
                ],
              },
            },
          ],
        },
      },
    },
    Outputs: {
      RoleArn: {
        Description: 'ARN of the cross-account upload IAM role',
        Value: {
          'Fn::GetAtt': ['CrossAccountUploadRole', 'Arn'],
        },
        Export: {
          Name: {
            'Fn::Sub': '${AWS::StackName}-UploadRoleArn',
          },
        },
      },
      ExternalId: {
        Description: 'External ID required for role assumption',
        Value: config.externalId,
        Export: {
          Name: {
            'Fn::Sub': '${AWS::StackName}-ExternalId',
          },
        },
      },
      RoleName: {
        Description: 'Name of the IAM role',
        Value: {
          Ref: 'CrossAccountUploadRole',
        },
      },
    },
  };

  return JSON.stringify(template, null, 2);
}

export function generateMinimalCloudFormationTemplate(
  config: CloudFormationConfig
): string {
  return generateCloudFormationTemplate(config);
}
