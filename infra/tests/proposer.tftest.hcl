# Runs with mocked providers: no AWS credentials needed and nothing is created.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_region" {
    defaults = { region = "eu-west-1", name = "eu-west-1" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:eu-west-1:111122223333:key/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::least-privilege-proposer-mock", bucket = "least-privilege-proposer-mock" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:eu-west-1:111122223333:least-privilege-proposer" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:eu-west-1:111122223333:log-group:/aws/lambda/least-privilege-proposer" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/mock" }
  }
  mock_resource "aws_sqs_queue" {
    defaults = { arn = "arn:aws:sqs:eu-west-1:111122223333:least-privilege-proposer-dlq" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:eu-west-1:111122223333:function:least-privilege-proposer" }
  }
}

variables {
  trail_bucket_name = "org-cloudtrail"
  managed_role_arns = ["arn:aws:iam::111122223333:role/ingest-lambda", "arn:aws:iam::111122223333:role/web-app"]
}

run "proposer_policy_has_no_wildcard_actions_or_resources" {
  command = apply

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.fn.policy).Statement :
      alltrue([for a in s.Action : !strcontains(a, "*")])
    ])
    error_message = "the proposer's own policy must name every action"
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.fn.policy).Statement :
      alltrue([for r in s.Resource : r != "*"])
    ])
    error_message = "the proposer's own policy must not use Resource \"*\""
  }

  assert {
    condition     = !strcontains(aws_iam_role_policy.fn.policy, "iam:Put") && !strcontains(aws_iam_role_policy.fn.policy, "iam:Attach")
    error_message = "the proposer must not be able to change roles"
  }
}

run "iam_reads_are_limited_to_managed_roles" {
  command = apply

  assert {
    condition = toset(one([
      for s in jsondecode(aws_iam_role_policy.fn.policy).Statement : s.Resource if s.Sid == "ReadManagedRolePolicies"
    ])) == toset(var.managed_role_arns)
    error_message = "IAM reads must be scoped to the managed roles"
  }

  assert {
    condition     = aws_lambda_function.fn.environment[0].variables.ROLE_ARNS == join(",", var.managed_role_arns)
    error_message = "the function must be told exactly the managed roles"
  }
}

run "proposals_are_private_and_encrypted" {
  command = apply

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.proposals.block_public_acls,
      aws_s3_bucket_public_access_block.proposals.block_public_policy,
      aws_s3_bucket_public_access_block.proposals.ignore_public_acls,
      aws_s3_bucket_public_access_block.proposals.restrict_public_buckets,
    ])
    error_message = "public access must be blocked"
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.proposals.rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
    error_message = "proposals must be KMS-encrypted"
  }
}

run "trail_key_permission_only_when_given" {
  command = apply

  variables {
    trail_kms_key_arn = "arn:aws:kms:eu-west-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  }

  assert {
    condition     = strcontains(aws_iam_role_policy.fn.policy, "TrailKey")
    error_message = "a trail KMS key must be decryptable when one is given"
  }
}

run "rejects_too_short_a_history" {
  command = plan

  variables {
    history_days = 7
  }

  expect_failures = [var.history_days]
}
