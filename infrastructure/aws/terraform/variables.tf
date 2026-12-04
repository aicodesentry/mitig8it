variable "account_id" {
  description = "AWS account that this configuration is allowed to touch."
  type        = string
  default     = "219244752688"
}

variable "region" {
  description = "Region for everything except CloudFront certificates."
  type        = string
  default     = "us-east-2"
}

variable "name" {
  description = "Name prefix for every resource."
  type        = string
  default     = "mitig8it"
}

variable "environment" {
  description = "Environment segment used in SSM parameter paths and the log group."
  type        = string
  default     = "prod"
}

variable "instance_type" {
  description = "EC2 instance type. Must be x86_64: semgrep has no arm64 wheel."
  type        = string
  default     = "t3.small"
}

variable "root_volume_size_gb" {
  description = "Root gp3 volume size in GB."
  type        = number
  default     = 30
}

variable "docker_compose_version" {
  description = "Docker Compose plugin release installed by user_data (GitHub release tag)."
  type        = string
  default     = "v2.39.4"
}

variable "github_repository" {
  description = "GitHub owner/repo allowed to assume the deploy role."
  type        = string
  default     = "aicodesentry/mitig8it"
}

variable "github_branch" {
  description = "Branch whose workflows (push or workflow_dispatch) may assume the deploy role."
  type        = string
  default     = "main"
}

variable "create_github_oidc_provider" {
  description = "Create the token.actions.githubusercontent.com OIDC provider. Set false if the account already has one; it is then looked up."
  type        = bool
  default     = true
}

variable "frontend_aliases" {
  description = "Custom domain names for the CloudFront distribution, for example [\"mitig8it.com\"]. Requires frontend_acm_cert_arn."
  type        = list(string)
  default     = []
}

variable "frontend_acm_cert_arn" {
  description = "ACM certificate ARN for frontend_aliases. Must be issued in us-east-1. Leave null to use the default CloudFront certificate."
  type        = string
  default     = null

  validation {
    condition     = var.frontend_acm_cert_arn == null || can(regex("^arn:aws:acm:us-east-1:", var.frontend_acm_cert_arn))
    error_message = "frontend_acm_cert_arn must be an ACM certificate in us-east-1."
  }
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the container log group."
  type        = number
  default     = 7
}

variable "frontend_domain" {
  description = "Custom frontend host name, for example www.mitig8it.com. Creates a us-east-1 ACM certificate validated by a DNS record added by hand."
  type        = string
  default     = null
}

variable "frontend_domain_ready" {
  description = "Set true once the certificate validation record exists in DNS; then the domain is attached to CloudFront."
  type        = bool
  default     = false
}

variable "api_domain" {
  description = "Host name CloudFront uses to reach the API on EC2 (must resolve to the Elastic IP and match Caddy's API_HOST). Null uses <eip>.sslip.io."
  type        = string
  default     = null
}
