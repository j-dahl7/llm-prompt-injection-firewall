variable "project_name" {
  description = "Project name used for resource naming"
  type        = string
  default     = "llm-firewall"

  validation {
    condition = (
      length(var.project_name) >= 3 &&
      length(var.project_name) <= 40 &&
      can(regex("^[a-z0-9][a-z0-9-]*[a-z0-9]$", var.project_name))
    )
    error_message = "project_name must be 3-40 lowercase letters, digits, or hyphens and must start and end with a letter or digit."
  }
}

variable "aws_region" {
  description = "AWS region for deployment"
  type        = string
  default     = "us-east-1"
}

variable "tags" {
  description = "Tags to apply to all resources"
  type        = map(string)
  default = {
    Project     = "llm-firewall"
    Environment = "lab"
    ManagedBy   = "terraform"
  }
}

variable "allowed_origins" {
  description = "Trusted browser origins allowed to call the firewall API"
  type        = list(string)

  validation {
    condition = (
      length(var.allowed_origins) > 0 &&
      length(var.allowed_origins) <= 20 &&
      length(distinct(var.allowed_origins)) == length(var.allowed_origins) &&
      alltrue([
        for origin in var.allowed_origins : can(regex(
          "^https://([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9])(:[0-9]{1,5})?$|^http://(localhost|127\\.0\\.0\\.1)(:[0-9]{1,5})?$",
          origin,
        ))
      ])
    )
    error_message = "allowed_origins must contain HTTPS origins, except HTTP is allowed for localhost development."
  }
}

variable "api_secret_arn" {
  description = "Full ARN of an existing Secrets Manager plaintext authentication secret"
  type        = string
  nullable    = false
  validation {
    condition     = can(regex("^arn:aws:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+-[a-zA-Z0-9]{6}$", var.api_secret_arn))
    error_message = "Provide a complete Secrets Manager ARN for the client authentication key."
  }
}

variable "fingerprint_secret_arn" {
  description = "Separate Secrets Manager ARN for the server-only prompt fingerprint key"
  type        = string
  nullable    = false
  validation {
    condition     = can(regex("^arn:aws:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+-[a-zA-Z0-9]{6}$", var.fingerprint_secret_arn))
    error_message = "Provide a complete Secrets Manager ARN for the fingerprint key."
  }
}

variable "alarm_topic_arn" {
  description = "Existing standard SNS topic ARN with confirmed subscribers in this region and account"
  type        = string
  nullable    = false
  validation {
    condition     = can(regex("^arn:aws:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$", var.alarm_topic_arn))
    error_message = "Provide a standard SNS topic ARN without wildcards."
  }
}

variable "reserved_concurrency" {
  description = "Maximum parallel Lambda invocations reserved from the account's regional capacity"
  type        = number
  default     = 2
  nullable    = false
  validation {
    condition     = var.reserved_concurrency >= 1 && var.reserved_concurrency <= 10 && floor(var.reserved_concurrency) == var.reserved_concurrency
    error_message = "Choose a whole number from 1 through 10 after checking regional capacity."
  }
}

variable "attack_retention_days" {
  description = "Days before new attack metadata expires; DynamoDB TTL deletion is asynchronous"
  type        = number
  default     = 14

  validation {
    condition     = var.attack_retention_days >= 1 && var.attack_retention_days <= 365 && floor(var.attack_retention_days) == var.attack_retention_days
    error_message = "attack_retention_days must be a whole number between 1 and 365."
  }
}
