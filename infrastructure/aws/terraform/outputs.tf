output "instance_id" {
  description = "EC2 instance ID of the backend host (target for SSM SendCommand)."
  value       = aws_instance.host.id
}

output "elastic_ip" {
  description = "Elastic IP of the backend host."
  value       = aws_eip.host.public_ip
}

output "api_host_sslip" {
  description = "Hostname for the API until a custom domain exists. Caddy gets a certificate for it."
  value       = "${aws_eip.host.public_ip}.sslip.io"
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
  description = "Public URL of the frontend (CloudFront default domain)."
  value       = "https://${aws_cloudfront_distribution.frontend.domain_name}"
}

output "frontend_cert_validation_record" {
  description = "Add this CNAME at the DNS host to validate the frontend certificate."
  value = var.frontend_domain == null ? null : [
    for o in aws_acm_certificate.frontend[0].domain_validation_options : {
      name  = o.resource_record_name
      type  = o.resource_record_type
      value = o.resource_record_value
    }
  ]
}
