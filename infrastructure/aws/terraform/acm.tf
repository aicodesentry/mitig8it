# Certificate for the frontend domain. DNS stays at IONOS (Zoho mail lives
# there), so the validation CNAME is added by hand: see the
# frontend_cert_validation_record output.
resource "aws_acm_certificate" "frontend" {
  provider          = aws.us_east_1
  domain_name       = var.frontend_domain
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "frontend" {
  provider        = aws.us_east_1
  certificate_arn = aws_acm_certificate.frontend.arn

  timeouts {
    create = "15m"
  }
}

moved {
  from = aws_acm_certificate.frontend[0]
  to   = aws_acm_certificate.frontend
}

moved {
  from = aws_acm_certificate_validation.frontend[0]
  to   = aws_acm_certificate_validation.frontend
}
