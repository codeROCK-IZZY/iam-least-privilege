variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "name" {
  type    = string
  default = "least-privilege-proposer"
}

variable "trail_bucket_name" {
  description = "S3 bucket CloudTrail delivers to (existing; this module only reads it)."
  type        = string
}

variable "trail_prefix" {
  description = "Prefix before AWSLogs/ in the trail bucket, with a trailing slash, or empty."
  type        = string
  default     = ""
}

variable "trail_kms_key_arn" {
  description = "KMS key the trail's log files are encrypted with, if any."
  type        = string
  default     = ""
}

variable "managed_role_arns" {
  description = "Roles to propose policies for. The proposer can read their inline policies and nothing else in IAM."
  type        = list(string)
  validation {
    condition     = length(var.managed_role_arns) > 0 && alltrue([for a in var.managed_role_arns : can(regex("^arn:aws:iam::[0-9]{12}:role/", a))])
    error_message = "managed_role_arns must be a non-empty list of IAM role ARNs."
  }
}

variable "history_days" {
  description = "Days of CloudTrail history per proposal. Shorter than the slowest job's cycle means the proposal will break that job (see the README)."
  type        = number
  default     = 30
  validation {
    condition     = var.history_days >= 14 && var.history_days <= 90
    error_message = "history_days must be between 14 and 90."
  }
}

variable "schedule" {
  type    = string
  default = "cron(0 6 ? * MON *)"
}

variable "log_retention_days" {
  type    = number
  default = 365
}

variable "proposal_retention_days" {
  type    = number
  default = 365
}
