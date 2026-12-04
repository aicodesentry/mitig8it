locals {
  tags = {
    Project = "mitig8it"
  }

  ecr_repositories = toset([
    "${var.name}/api-service",
    "${var.name}/github-service",
    "${var.name}/analysis-service",
    "${var.name}/remediation-service",
  ])

  deploy_bucket_name   = "${var.name}-deploy-${var.account_id}"
  frontend_bucket_name = "${var.name}-frontend-${var.account_id}"
  log_group_name       = "/${var.name}/${var.environment}"
  ssm_path             = "/${var.name}/${var.environment}"
}

data "aws_partition" "current" {}
