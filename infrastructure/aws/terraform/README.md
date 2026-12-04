# mitig8it on AWS (Terraform)

One EC2 host (t3.small, Amazon Linux 2023) runs the four backend services with
docker compose behind Caddy. The frontend is a private S3 bucket behind
CloudFront. Postgres stays on Neon. Region `us-east-2`, account `219244752688`.

What this creates: 4 ECR repositories, the deploy and frontend buckets, the
CloudFront distribution, the EC2 host with an Elastic IP and a security group
(80 and 443 only, no SSH), the host role, the `/mitig8it/prod` log group, the
GitHub OIDC provider and the `mitig8it-github-deploy` role.

What it does not create: SSM parameter values under
`/mitig8it/prod/{api,github,analysis,remediation}/`. Put those in yourself as
SecureString. Terraform only grants the host read access.

## 1. Bootstrap the state bucket (once)

```bash
aws s3api create-bucket --bucket mitig8it-tfstate-219244752688 \
  --region us-east-2 --create-bucket-configuration LocationConstraint=us-east-2
aws s3api put-bucket-versioning --bucket mitig8it-tfstate-219244752688 \
  --versioning-configuration Status=Enabled
aws s3api put-public-access-block --bucket mitig8it-tfstate-219244752688 \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket mitig8it-tfstate-219244752688 \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
```

Locking uses an S3 lock file (`use_lockfile = true`), so no DynamoDB table.
Terraform 1.10 or newer is required.

## 2. Plan and apply

```bash
cd infrastructure/aws/terraform
cp terraform.tfvars.example terraform.tfvars   # optional, defaults match
terraform init
terraform plan -out tfplan
terraform apply tfplan
```

If the account already has the `token.actions.githubusercontent.com` OIDC
provider, set `create_github_oidc_provider = false`.

## 3. After apply

- Load the SSM parameters (SecureString) for each service.
- Put `github_deploy_role_arn`, `instance_id`, `deploy_bucket`,
  `frontend_bucket` and `cloudfront_distribution_id` into the GitHub
  repository variables the deploy workflow reads.
- The API hostname is `api_host_sslip` (`<elastic ip>.sslip.io`) until a
  custom domain exists. Ports 80 and 443 must stay open for Caddy's ACME check.
- Shell access is through SSM Session Manager:
  `aws ssm start-session --target <instance_id> --region us-east-2`.

## Notes

- The AMI is ignored after creation so a new AL2023 release does not replace
  the host. Replace on purpose with `terraform apply -replace=aws_instance.host`.
- `user_data.sh` runs only on first boot. Editing it updates the instance
  attribute but does not rerun it.
- The instance metadata hop limit is 1, so containers cannot use the host role.
  Read SSM parameters on the host and pass them to containers as env.
- ECR keeps the last 5 images per repository.
- CloudFront mirrors `firebase.json`: `/auth/callback` goes to S3 (SPA route);
  `/auth`, `/auth/*`, `/api`, `/api/*` and `/health` go to the API on
  `<elastic ip>.sslip.io:443` with caching off and all viewer headers, cookies
  and query strings forwarded (except Host). The frontend can keep calling the
  API same-origin. Caddy must serve a valid certificate for the sslip.io name.
- SPA fallback is the `spa-rewrite.js` CloudFront Function on the S3 behaviors
  only (extensionless paths become `/index.html`), so API 403 and 404 answers
  pass through unchanged.
- Custom domain later: request an ACM certificate in us-east-1 (use the
  `aws.us_east_1` provider alias if Terraform manages it), then set
  `frontend_aliases` and `frontend_acm_cert_arn`.
