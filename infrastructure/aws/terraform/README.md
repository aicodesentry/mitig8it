# mitig8it on AWS (Terraform)

This directory holds the Terraform for mitig8it's production infrastructure. This page covers
what it creates and how to apply it. The full deployment guide, including the release workflow
and secrets, is [docs/deployment/aws.md](../../../docs/deployment/aws.md).

One EC2 host (t3.small, Amazon Linux 2023) runs the api, github and analysis services with
docker compose behind Caddy. The remediation image is built but not started. The frontend is a private S3 bucket behind
CloudFront. Postgres stays on Neon. Region `us-east-2`, account `219244752688`.

What this creates: 4 ECR repositories, the deploy and frontend buckets, the
CloudFront distribution, the EC2 host with an Elastic IP and a security group
(80 and 443 only, no SSH), the host role, the `/mitig8it/prod` log group, the
GitHub OIDC provider and the `mitig8it-github-deploy` role.

What it does not create: the SSM parameter values under
`/mitig8it/prod/{api,github,analysis,remediation}/`. Create them with
`bash infrastructure/aws/set-secrets.sh`. Terraform only grants the host read access.
(The `/mitig8it/prod/caddy/ORIGIN_VERIFY_SECRET` parameter is the exception: Terraform creates it.)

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

On a fresh account, create the CloudFront certificate first and add its DNS validation record,
as described in [aws.md](../../../docs/deployment/aws.md#one-time-setup). Then:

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

- Load the SSM parameters with `bash infrastructure/aws/set-secrets.sh`.
- Put `github_deploy_role_arn`, `instance_id`, `deploy_bucket`,
  `frontend_bucket` and `cloudfront_distribution_id` into the GitHub
  repository variables the deploy workflow reads.
- DNS (at IONOS): `www` CNAME to the CloudFront domain, `api` and the apex
  as A records to the Elastic IP, plus the ACM validation CNAME from the
  `frontend_cert_validation_record` output. Ports 80 and 443 must stay open
  for Caddy's ACME check.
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
- CloudFront routing: `/auth/callback` goes to S3 (SPA route);
  `/auth`, `/auth/*`, `/api`, `/api/*` and `/health` go to the API on
  `api_domain` on port 443 with caching off and all viewer headers, cookies
  and query strings forwarded (except Host). The frontend calls the API
  same-origin.
- SPA fallback is the `spa-rewrite.js` CloudFront Function on the S3 behaviors
  only (extensionless paths become `/index.html`), so API 403 and 404 answers
  pass through unchanged.
- The `www` certificate is ACM in us-east-1 (`acm.tf`), validated by DNS.
