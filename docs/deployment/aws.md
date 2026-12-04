# Deployment on AWS

This is the operator's guide to the production deployment: what runs where, how a release is
deployed, the one-time setup, secrets, rollback and cost. Infrastructure code is in
`infrastructure/aws/`; the Terraform details are in
[infrastructure/aws/terraform/README.md](../../infrastructure/aws/terraform/README.md).

Production runs in AWS account `219244752688`, region `us-east-2`. The backend is one EC2
host running docker compose. The frontend is a static build in S3 behind CloudFront. Postgres
is Neon, outside AWS. There is one environment and no staging.

`infrastructure/aws/` holds the Terraform (`terraform/`), the files that run on the host
(`host/`) and the secret script (`set-secrets.sh`).

## Targets

| Component | Where it runs | Public address |
|---|---|---|
| Frontend | S3 bucket `mitig8it-frontend-<account>`, private, served by CloudFront through Origin Access Control | `https://www.mitig8it.com` |
| API service | `api` container on the EC2 host, behind Caddy | `https://api.mitig8it.com`, and `/api`, `/auth`, `/health` on www through CloudFront |
| GitHub service | `github` container, gRPC on the private compose network | none |
| Analysis service | `analysis` container, gRPC on the private compose network | none |
| Remediation service | not running (see below) | none |
| Caddy | `caddy` container, the only one that publishes ports (80, 443) | `api.mitig8it.com`, and `mitig8it.com` (redirects to www) |
| Database | Neon Postgres | none |

Other pieces Terraform creates:

- EC2 `t3.small` (x86_64, Amazon Linux 2023) with an Elastic IP and a 2 GB swapfile. The
  security group allows 80 and 443 in and nothing else; there is no SSH.
- Four ECR repositories, `mitig8it/{api,github,analysis,remediation}-service`. Each keeps
  the last 5 images.
- A deploy bucket, `mitig8it-deploy-<account>`. The host pulls the files in `host/` from it.
- SSM Parameter Store under `/mitig8it/prod/` for every secret.
- CloudWatch log group `/mitig8it/prod`, one log stream per container, 7 day retention.
- An IAM role for the host (pull from ECR, read its SSM path, read the deploy bucket, write
  logs) and `mitig8it-github-deploy`, a role GitHub Actions assumes through OIDC. Only
  workflows running on `main` in `aicodesentry/mitig8it` can assume it.

CloudFront sends `/api/*`, `/auth/*` and `/health` to the API at `api.mitig8it.com`, with
caching off, so the browser calls the API on its own origin and the session cookie stays
first-party. `/auth/callback` is a frontend route and goes to S3. CloudFront adds a shared
`X-Origin-Verify` header; Caddy uses it to trust the client address CloudFront forwards.
GitHub webhooks reach `api.mitig8it.com` directly.

### Remediation does not run in production

The remediation service is not built, deployed or configured on AWS. It refuses
`SANDBOX_DRIVER=local` in production, and AWS has no isolated sandbox for repository checks.
The API runs with `REMEDIATION_ENABLED=false`. Adding it back needs an isolated sandbox driver
first; the `mitig8it/remediation-service` ECR repository is kept for that.

## Release flow

Every push to `main` deploys automatically: when `CI` succeeds for that push, the `Deploy AWS`
workflow (`.github/workflows/deploy-aws.yml`) deploys the exact commit CI tested. To redeploy
or roll back, run `Deploy AWS` from `main` in the Actions tab; the optional `ref` input picks a
commit, and empty means the commit `main` points at.

1. `verify-ci` resolves the ref to a full SHA and stops unless a `CI` run for that exact
   commit on `main` succeeded.
2. `build-images` checks the quality evidence gate in compatibility mode (the rule-quality
   gate must pass; legacy rules without independent evidence may ship), prints the strict
   result without enforcing it, builds the three images for
   `linux/amd64`, and pushes them to ECR tagged with the full SHA.
3. `deploy-backend` uploads `infrastructure/aws/host/` to the deploy bucket, then uses SSM
   Run Command to run `/opt/mitig8it/deploy.sh <sha>` on the instance. `deploy.sh`:
   1. logs in to ECR and runs `render-env.sh`, which writes `env/<service>.env` files from
      SSM;
   2. pulls the images;
   3. runs `npm run db:migrate` from the API image with the migration credential, then
      `db:provision-runtime` and `db:verify-runtime` (see the
      [runtime database role runbook](../runbooks/runtime-database-role.md));
   4. runs `docker compose up -d` and waits up to 300 seconds for every container to report
      healthy;
   5. prunes old images.

   The job then checks `https://api.mitig8it.com/health`.
4. `frontend` runs only after the backend is healthy. It builds the frontend with
   `VITE_API_URL` empty (same origin), uploads it to S3 (hashed assets cached for a year,
   everything else `no-cache`), invalidates CloudFront, and checks `/health`, `/` and
   `/dashboard` through `https://www.mitig8it.com`.

The workflow has its own concurrency group, so two deploys never overlap. Migrations never
run at container start (`AUTO_MIGRATE=false`).

### GitHub repository variables

`Deploy AWS` reads these variables (no secrets: AWS access is OIDC only):

| Variable | Value |
|---|---|
| `AWS_DEPLOY_ROLE_ARN` | Terraform output `github_deploy_role_arn` |
| `AWS_INSTANCE_ID` | output `instance_id` |
| `AWS_DEPLOY_BUCKET` | output `deploy_bucket` |
| `AWS_FRONTEND_BUCKET` | output `frontend_bucket` |
| `AWS_CLOUDFRONT_DISTRIBUTION_ID` | output `cloudfront_distribution_id` |
| `AWS_API_HOST` | `api.mitig8it.com` |
| `AWS_APEX_HOST` | `mitig8it.com` |
| `AWS_FRONTEND_URL` | `https://www.mitig8it.com` |

## One-time setup

1. **State bucket.** Create `mitig8it-tfstate-219244752688` as described in
   `infrastructure/aws/terraform/README.md`. Terraform 1.10 or newer is required.
2. **Certificate first.** The CloudFront certificate for `www.mitig8it.com` is in ACM in
   `us-east-1` and is validated by DNS. Create it on its own and read the record:

   ```bash
   cd infrastructure/aws/terraform
   terraform init
   terraform apply -target=aws_acm_certificate.frontend
   terraform output frontend_cert_validation_record
   ```

   Add that CNAME at IONOS. Leave it there: ACM needs it for every renewal.
3. **Everything else.** `terraform apply`. It waits up to 15 minutes for the certificate to
   be issued before attaching it to CloudFront.
4. **DNS at IONOS.** DNS stays at IONOS because the mail records live there.

   | Name | Type | Value |
   |---|---|---|
   | `www` | CNAME | output `cloudfront_domain` |
   | `@` (mitig8it.com) | A | output `elastic_ip` |
   | `api` | A | output `elastic_ip` |
   | ACM validation name | CNAME | from step 2 |

   The apex points at the host, not CloudFront, because IONOS cannot alias an apex to
   CloudFront. Caddy answers it with a permanent redirect to www. Caddy gets its own
   certificates from Let's Encrypt, so ports 80 and 443 must stay open.
5. **Secrets.** Run `bash infrastructure/aws/set-secrets.sh` yourself, in a terminal signed in
   to the account. It generates the JWT secret, encryption key, internal service secrets and
   the runtime database login, and prompts (hidden input) for the Neon owner connection
   string, the GitHub App values and the Gemini API key. It skips parameters that already
   exist; `--force` overwrites them.
6. **Repository variables.** Set the variables in the table above.
7. **GitHub App.** Webhook URL `https://api.mitig8it.com/webhooks/github`, callback URL
   `https://www.mitig8it.com/auth/github/callback`.
8. **First release.** Run `Deploy AWS`.

Shell access to the host is through SSM Session Manager:
`aws ssm start-session --target <instance_id> --region us-east-2`.

## Secrets in SSM

Every value is a `SecureString` under `/mitig8it/prod/<service>/<ENV_NAME>`. On each deploy
`render-env.sh` reads each service's path and writes `/opt/mitig8it/env/<service>.env`
(mode 600, root only). A missing required name fails the deploy.

| Path | Names |
|---|---|
| `/mitig8it/prod/api/` | `JWT_SECRET`, `ENCRYPTION_KEY`, `DATABASE_URL` (runtime role), `DATABASE_MIGRATION_URL` (owner; used by `deploy.sh` only, kept out of the API env file), `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_SERVICE_INTERNAL_SECRET`, `ANALYSIS_SERVICE_INTERNAL_SECRET`, `REMEDIATION_SERVICE_INTERNAL_SECRET` |
| `/mitig8it/prod/github/` | `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_SERVICE_INTERNAL_SECRET`, `WEBHOOK_SECRET` |
| `/mitig8it/prod/analysis/` | `GEMINI_API_KEY`, `ANALYSIS_SERVICE_INTERNAL_SECRET` |
| `/mitig8it/prod/remediation/` | `REMEDIATION_SERVICE_INTERNAL_SECRET` (and optional `REPAIR_LLM_*`) |
| `/mitig8it/prod/caddy/` | `ORIGIN_VERIFY_SECRET`, created by Terraform |

Values that two services share (the GitHub App, webhook secret and internal secrets) are
stored once per service and must match. `set-secrets.sh` writes both copies.

To rotate one secret, run `bash infrastructure/aws/set-secrets.sh --only <NAME>`, for example
`--only GITHUB_WEBHOOK_SECRET`. It works with any parameter name. Then redeploy so the env
files are rewritten. A new webhook secret must also go into the GitHub App settings.

## Logs and monitoring

Container logs go to the CloudWatch log group `/mitig8it/prod`, one stream per container. The
API exposes `/metrics`, but nothing scrapes it in production, and no alerts are deployed. See the
[observability runbook](../runbooks/observability.md).

## Rollback

`deploy.sh` takes any image tag that is still in ECR, which means the last 5 releases. To put
the backend back on an earlier commit, run it on the host with that commit's full SHA:

```bash
aws ssm send-command --region us-east-2 \
  --instance-ids <instance_id> \
  --document-name AWS-RunShellScript \
  --parameters 'commands=["/opt/mitig8it/deploy.sh <previous sha>"]'
```

Then read the output with `aws ssm get-command-invocation`, or open a Session Manager shell and
run the same command there.

The frontend has no versions in S3. To roll it back, run `Deploy AWS` with `ref` set to the
earlier commit; that rebuilds and redeploys everything from that commit, and needs a green CI
run for it.

Migrations are forward-only. Rolling back the images does not roll back the schema, and the
older code runs against the newer schema. Read [the rollback runbook](../runbooks/rollback.md)
before rolling back across a release that ran a migration.

## Cost

The steady cost is the `t3.small` instance (standard CPU credits), its 30 GB gp3 volume, the
Elastic IP, CloudFront, S3, ECR storage and CloudWatch Logs. The account is on the AWS Free
plan, and its credits pay for this until 2027-05-26. After that date the account is billed
normally. Neon and the Gemini API are billed separately.
