output "proposals_bucket" {
  value = aws_s3_bucket.proposals.bucket
}

output "topic_arn" {
  value = aws_sns_topic.proposals.arn
}

output "function_name" {
  value = aws_lambda_function.fn.function_name
}

output "proposer_policy" {
  description = "The proposer's own policy, for review."
  value       = aws_iam_role_policy.fn.policy
}
