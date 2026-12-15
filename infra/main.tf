data "aws_caller_identity" "this" {}
data "aws_region" "this" {}

locals {
  account     = data.aws_caller_identity.this.account_id
  trail_logs  = "arn:aws:s3:::${var.trail_bucket_name}/${var.trail_prefix}AWSLogs/${local.account}/CloudTrail/*"
  role_names  = [for a in var.managed_role_arns : element(split("/", a), length(split("/", a)) - 1)]
  log_group   = "/aws/lambda/${var.name}"
  trail_kms   = var.trail_kms_key_arn == "" ? [] : [var.trail_kms_key_arn]
  proposals_k = "proposals/*"
}

# --- encryption ----------------------------------------------------------------------------

resource "aws_kms_key" "this" {
  description         = "${var.name}: proposals bucket, SNS topic and logs"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdmin"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.account}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${data.aws_region.this.region}.amazonaws.com" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*", "kms:ReEncrypt*", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnLike = { "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${data.aws_region.this.region}:${local.account}:log-group:${local.log_group}" } }
      },
      {
        Sid       = "CloudWatchAlarmsToSNS"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
      },
    ]
  })
}

# --- proposals bucket ----------------------------------------------------------------------

resource "aws_s3_bucket" "proposals" {
  #checkov:skip=CKV_AWS_144:Proposals are regenerated weekly from CloudTrail; cross-region replication adds cost without protecting anything irreplaceable.
  #checkov:skip=CKV2_AWS_62:Nothing consumes object events; the SNS message is sent by the function itself.
  #checkov:skip=CKV_AWS_18:Access logging needs a separate log bucket; reads are rare and visible in CloudTrail data events if enabled.
  bucket_prefix = "${var.name}-"
}

resource "aws_s3_bucket_public_access_block" "proposals" {
  bucket                  = aws_s3_bucket.proposals.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "proposals" {
  bucket = aws_s3_bucket.proposals.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "proposals" {
  bucket = aws_s3_bucket.proposals.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.this.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "proposals" {
  bucket = aws_s3_bucket.proposals.id
  rule {
    id     = "expire-old-proposals"
    status = "Enabled"
    filter {}
    expiration {
      days = var.proposal_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_s3_bucket_policy" "proposals" {
  bucket = aws_s3_bucket.proposals.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.proposals.arn, "${aws_s3_bucket.proposals.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# --- notification --------------------------------------------------------------------------

resource "aws_sns_topic" "proposals" {
  name              = var.name
  kms_master_key_id = aws_kms_key.this.arn
}

# --- the function --------------------------------------------------------------------------

data "archive_file" "code" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/.build/proposer.zip"
  excludes    = ["**/__pycache__/**", "**/*.egg-info/**"]
}

resource "aws_cloudwatch_log_group" "fn" {
  name              = local.log_group
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.this.arn
}

resource "aws_iam_role" "fn" {
  name = var.name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }]
  })
}

# The proposer's own policy is written the way it recommends: named actions on named resources.
locals {
  fn_statements = concat(
    [
      {
        Sid       = "ListTrailLogs"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = ["arn:aws:s3:::${var.trail_bucket_name}"]
        Condition = { StringLike = { "s3:prefix" = ["${var.trail_prefix}AWSLogs/${local.account}/CloudTrail/*"] } }
      },
      { Sid = "ReadTrailLogs", Effect = "Allow", Action = ["s3:GetObject"], Resource = [local.trail_logs] },
      { Sid = "ReadManagedRolePolicies", Effect = "Allow", Action = ["iam:ListRolePolicies", "iam:GetRolePolicy"], Resource = var.managed_role_arns },
      { Sid = "WriteProposals", Effect = "Allow", Action = ["s3:PutObject"], Resource = ["${aws_s3_bucket.proposals.arn}/${local.proposals_k}"] },
      { Sid = "Notify", Effect = "Allow", Action = ["sns:Publish"], Resource = [aws_sns_topic.proposals.arn] },
      { Sid = "OwnKey", Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = [aws_kms_key.this.arn] },
      { Sid = "Logs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = ["${aws_cloudwatch_log_group.fn.arn}:*"] },
    ],
    length(local.trail_kms) == 0 ? [] : [{ Sid = "TrailKey", Effect = "Allow", Action = ["kms:Decrypt"], Resource = local.trail_kms }],
  )
}

resource "aws_iam_role_policy" "fn" {
  name   = "least-privilege"
  role   = aws_iam_role.fn.id
  policy = jsonencode({ Version = "2012-10-17", Statement = local.fn_statements })
}

resource "aws_sqs_queue" "dlq" {
  name                    = "${var.name}-dlq"
  sqs_managed_sse_enabled = true
}

resource "aws_lambda_function" "fn" {
  #checkov:skip=CKV_AWS_117:Reads S3 and IAM through public endpoints; a VPC would add NAT or endpoints for no isolation gain.
  #checkov:skip=CKV_AWS_272:Code signing needs a signing profile and pipeline outside this module.
  #checkov:skip=CKV_AWS_173:The environment holds bucket names and role ARNs, not secrets; it is encrypted with the default AWS key.
  function_name                  = var.name
  role                           = aws_iam_role.fn.arn
  runtime                        = "python3.13"
  handler                        = "leastpriv.aws_handler.handler"
  filename                       = data.archive_file.code.output_path
  source_code_hash               = data.archive_file.code.output_base64sha256
  timeout                        = 300
  memory_size                    = 1024
  reserved_concurrent_executions = 1

  tracing_config {
    mode = "Active"
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  environment {
    variables = {
      TRAIL_BUCKET     = var.trail_bucket_name
      TRAIL_PREFIX     = var.trail_prefix
      ACCOUNT_ID       = local.account
      TRAIL_REGION     = data.aws_region.this.region
      PROPOSALS_BUCKET = aws_s3_bucket.proposals.bucket
      TOPIC_ARN        = aws_sns_topic.proposals.arn
      ROLE_ARNS        = join(",", var.managed_role_arns)
      DAYS             = tostring(var.history_days)
    }
  }

  depends_on = [aws_cloudwatch_log_group.fn]
}

resource "aws_iam_role_policy" "dlq" {
  name = "dead-letter"
  role = aws_iam_role.fn.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sqs:SendMessage"], Resource = [aws_sqs_queue.dlq.arn] }]
  })
}

# --- schedule and alarm --------------------------------------------------------------------

resource "aws_iam_role" "scheduler" {
  name = "${var.name}-scheduler"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }]
  })
}

resource "aws_iam_role_policy" "scheduler" {
  name = "invoke"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["lambda:InvokeFunction"], Resource = [aws_lambda_function.fn.arn] },
      { Effect = "Allow", Action = ["kms:Decrypt"], Resource = [aws_kms_key.this.arn] },
    ]
  })
}

resource "aws_scheduler_schedule" "weekly" {
  name                = var.name
  schedule_expression = var.schedule
  kms_key_arn         = aws_kms_key.this.arn
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = aws_lambda_function.fn.arn
    role_arn = aws_iam_role.scheduler.arn
    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "${var.name}-errors"
  alarm_description   = "The weekly proposal run failed; proposals are stale."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.fn.function_name }
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.proposals.arn]
}
