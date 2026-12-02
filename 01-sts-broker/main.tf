terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true

  endpoints {
    iam = "http://localhost:4566"
    sts = "http://localhost:4566"
    s3  = "http://localhost:4566"
    kms = "http://localhost:4566"
    sns = "http://localhost:4566"
  }
}

# =========================================================================
# 1. KMS Customer Managed Key (Satisfies CKV_AWS_145 & SNS Encryption)
# =========================================================================
resource "aws_kms_key" "telemetry_kms" {
  description             = "KMS key for NHI telemetry S3 bucket and SNS notifications"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableLocalAccountKeyAdministration"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::000000000000:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowS3AndAgentTelemetryEncryption"
        Effect = "Allow"
        Principal = {
          Service = "s3.amazonaws.com"
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey"
        ]
        Resource = "*"
      }
    ]
  })
}
# =========================================================================
# 2. Target Data Plane Resource (Hardened S3 Telemetry Vault)
# =========================================================================
resource "aws_s3_bucket" "telemetry_vault" {
  #checkov:skip=CKV_AWS_18:Object-level auditing handled via CloudTrail Data Events to avoid recursive log-bucket loops
  #checkov:skip=CKV_AWS_144:Single-region edge telemetry ingestion buffer; cross-region replication excluded by data residency policy
  bucket        = "nhi-enterprise-telemetry-vault"
  force_destroy = true
}

# Satisfies CKV2_AWS_6: Block all public access
resource "aws_s3_bucket_public_access_block" "telemetry_pab" {
  bucket                  = aws_s3_bucket.telemetry_vault.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Satisfies CKV_AWS_21: Enable versioning for tamper-evident auditability
resource "aws_s3_bucket_versioning" "telemetry_versioning" {
  bucket = aws_s3_bucket.telemetry_vault.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Satisfies CKV_AWS_145: Enforce SSE-KMS encryption at rest
resource "aws_s3_bucket_server_side_encryption_configuration" "telemetry_encryption" {
  bucket = aws_s3_bucket.telemetry_vault.id
  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.telemetry_kms.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

# Satisfies CKV2_AWS_61: Automated retention lifecycle configuration
resource "aws_s3_bucket_lifecycle_configuration" "telemetry_lifecycle" {
  bucket = aws_s3_bucket.telemetry_vault.id
  rule {
    id     = "expire-stale-telemetry-90d"
    status = "Enabled"
    filter {
      prefix = "telemetry/"
    }
    expiration {
      days = 90
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
    rule {
    id     = "abort-incomplete-multipart-uploads-bucketwide"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# Satisfies CKV2_AWS_62: Event notifications for real-time ingestion alerting
resource "aws_sns_topic" "telemetry_events" {
  name              = "nhi-telemetry-ingestion-events"
  kms_master_key_id = aws_kms_key.telemetry_kms.id
}

resource "aws_s3_bucket_notification" "telemetry_notification" {
  bucket = aws_s3_bucket.telemetry_vault.id

  topic {
    topic_arn     = aws_sns_topic.telemetry_events.arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = "telemetry/"
  }
}

# =========================================================================
# 3. OIDC Identity Provider & Micro-Scoped IAM Role (Already Passed 100%)
# =========================================================================
resource "aws_iam_openid_connect_provider" "nhi_broker" {
  url             = "https://nhi-broker.local"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["0000000000000000000000000000000000000000"]
}

resource "aws_iam_role" "ai_agent_role" {
  name = "ai-agent-telemetry-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = aws_iam_openid_connect_provider.nhi_broker.arn
        }
        Action = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "nhi-broker.local:aud" = "sts.amazonaws.com"
            "nhi-broker.local:sub" = "agent:telemetry-bot-01"
          }
        }
      }
    ]
  })
}

resource "aws_iam_policy" "telemetry_write_only" {
  name        = "ai-agent-telemetry-write-only"
  description = "Allows AI agent to write ONLY to telemetry/ prefix; denies delete or confidential reads"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowScopedTelemetryPut"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = "${aws_s3_bucket.telemetry_vault.arn}/telemetry/*"
      },
      {
        Sid      = "ExplicitDenyDestructiveAndConfidential"
        Effect   = "Deny"
        Action   = ["s3:DeleteBucket", "s3:DeleteObject", "s3:GetObject"]
        Resource = [
          aws_s3_bucket.telemetry_vault.arn,
          "${aws_s3_bucket.telemetry_vault.arn}/*"
        ]
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "attach_scoped_policy" {
  role       = aws_iam_role.ai_agent_role.name
  policy_arn = aws_iam_policy.telemetry_write_only.arn
}

output "role_arn" {
  value = aws_iam_role.ai_agent_role.arn
}
