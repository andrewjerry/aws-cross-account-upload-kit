import {
  assertValidTemplateConfig,
  type TemplateConfig,
} from './validation.js';

export type TerraformConfig = TemplateConfig;

/**
 * Generates a least-privilege Terraform HCL module for cross-account S3
 * multipart uploads protected by a required `sts:ExternalId` condition.
 *
 * All interpolated fields are strictly validated before rendering to prevent
 * HCL injection or malformed policy documents.
 */
export function generateTerraformModule(config: TerraformConfig): string {
  assertValidTemplateConfig(config);

  const roleDescription =
    config.description ||
    `IAM role for cross-account uploads to ${config.bucketName}`;

  return `# Terraform module for cross-account S3 upload IAM role
# Generated for bucket: ${config.bucketName}

variable "bucket_name" {
  description = "S3 bucket name for file uploads"
  type        = string
  default     = "${config.bucketName}"
}

variable "role_name" {
  description = "Name of the IAM role"
  type        = string
  default     = "${config.roleName}"
}

variable "external_id" {
  description = "External ID required for role assumption"
  type        = string
  default     = "${config.externalId}"
  sensitive   = true
}

resource "aws_iam_role" "cross_account_upload_role" {
  name        = var.role_name
  description = "${roleDescription}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${config.trustedAccountId}:root"
        }
        Action = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "sts:ExternalId" = var.external_id
          }
        }
      }
    ]
  })

  tags = {
    Name        = var.role_name
    ManagedBy   = "aws-cross-account-upload-kit"
    Description = "IAM role for cross-account S3 uploads"
  }
}

resource "aws_iam_role_policy" "cross_account_s3_upload_policy" {
  name = "\${var.role_name}-s3-upload-policy"
  role = aws_iam_role.cross_account_upload_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:CreateMultipartUpload",
          "s3:CompleteMultipartUpload",
          "s3:AbortMultipartUpload",
          "s3:ListMultipartUploadParts"
        ]
        Resource = "arn:aws:s3:::\${var.bucket_name}/*"
      }
    ]
  })
}

output "role_arn" {
  description = "ARN of the cross-account upload IAM role"
  value       = aws_iam_role.cross_account_upload_role.arn
}

output "role_name" {
  description = "Name of the IAM role"
  value       = aws_iam_role.cross_account_upload_role.name
}

output "external_id" {
  description = "External ID required for role assumption"
  value       = var.external_id
  sensitive   = true
}
`;
}

export function generateMinimalTerraformModule(
  config: TerraformConfig
): string {
  return generateTerraformModule(config);
}
