output "instance_id" {
  description = "EC2 instance ID of the backend host (target for SSM SendCommand)."
  value       = aws_instance.host.id
}

output "elastic_ip" {
  description = "Elastic IP of the backend host."
  value       = aws_eip.host.public_ip
}


output "ecr_repository_urls" {
  description = "ECR repository URLs keyed by repository name."
  value       = { for name, repo in aws_ecr_repository.service : name => repo.repository_url }
}

output "deploy_bucket" {
  description = "S3 bucket holding host files under host/."
  value       = aws_s3_bucket.deploy.bucket
}

output "frontend_bucket" {
  description = "S3 bucket holding the built frontend."
  value       = aws_s3_bucket.frontend.bucket
}

output "cloudfront_distribution_id" {
  description = "CloudFront distribution ID for invalidations."
  value       = aws_cloudfront_distribution.frontend.id
}

output "cloudfront_domain" {
  description = "CloudFront domain name serving the frontend."
  value       = aws_cloudfront_distribution.frontend.domain_name
}

output "github_deploy_role_arn" {
  description = "Role ARN for aws-actions/configure-aws-credentials in GitHub Actions."
  value       = aws_iam_role.github_deploy.arn
}

output "log_group" {
  description = "CloudWatch log group for the docker awslogs driver."
  value       = aws_cloudwatch_log_group.app.name
}

output "frontend_url" {
  description = "Public URL of the frontend."
  value       = "https://${var.frontend_domain}"
}

output "frontend_cert_validation_record" {
  description = "CNAME that validates the frontend certificate; it must stay in DNS for renewals."
  value = [
    for o in aws_acm_certificate.frontend.domain_validation_options : {
      name  = o.resource_record_name
      type  = o.resource_record_type
      value = o.resource_record_value
    }
  ]
}
