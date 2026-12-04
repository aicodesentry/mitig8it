# Custom domain for the frontend. DNS stays at IONOS (Zoho mail lives there), so
# certificate validation is a CNAME added by hand. Two steps:
#   1. set frontend_domain, apply: creates the certificate; add the output
#      frontend_cert_validation_record at IONOS.
#   2. set frontend_domain_ready = true, apply: waits for ISSUED, then attaches
#      the domain to CloudFront.
resource "aws_acm_certificate" "frontend" {
  count             = var.frontend_domain == null ? 0 : 1
  provider          = aws.us_east_1
  domain_name       = var.frontend_domain
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "frontend" {
  count           = var.frontend_domain != null && var.frontend_domain_ready ? 1 : 0
  provider        = aws.us_east_1
  certificate_arn = aws_acm_certificate.frontend[0].arn

  timeouts {
    create = "15m"
  }
}

locals {
  frontend_cert_arn = length(aws_acm_certificate_validation.frontend) > 0 ? aws_acm_certificate_validation.frontend[0].certificate_arn : var.frontend_acm_cert_arn
  frontend_aliases  = length(aws_acm_certificate_validation.frontend) > 0 ? [var.frontend_domain] : var.frontend_aliases
}
