# Environment variables

This page lists the environment variables the services read, for contributors running the stack
locally and operators configuring production. Locally, every value comes from one root `.env`
file. In production, values come from SSM Parameter Store and the host compose file (see
[Production](#production)). Remediation variables are documented separately in the
[remediation service README](../../services/remediation-service/README.md).

Some names still use the old `GITHUB_SERVICE` or `codesentry` namespace (for example the local
database name), because the code expects them.

## Local setup

```bash
./scripts/setup-local-dev.sh
./scripts/validate-env.sh
docker compose up --build
```

`setup-local-dev.sh` copies `.env.example` to `.env` if needed and generates local values for
`JWT_SECRET`, `ENCRYPTION_KEY`, `GITHUB_WEBHOOK_SECRET` and `GITHUB_SERVICE_INTERNAL_SECRET`. You
still need real GitHub OAuth App and GitHub App credentials for the sign-in and webhook flow.

`docker-compose.yml` passes `.env` to every service and then overrides the values that differ
inside Docker, such as the database host (`postgres:5432`) and the gRPC addresses of the GitHub
and analysis services.

## Required

`./scripts/validate-env.sh` checks these.

| Variable | Used by | Description |
| --- | --- | --- |
| `DATABASE_URL` | API | PostgreSQL connection string. In production this is the restricted runtime login. |
| `DATABASE_MIGRATION_URL` | Migrations only | Owner login for migrations and role provisioning. Never give it to a running API or worker. See [runtime-database-role.md](../runbooks/runtime-database-role.md). |
| `JWT_SECRET` | API | Signs dashboard session tokens and OAuth state. |
| `ENCRYPTION_KEY` | API | 64 hex characters. Encrypts stored GitHub OAuth tokens. |
| `GITHUB_CLIENT_ID` | API | GitHub OAuth App client ID. |
| `GITHUB_CLIENT_SECRET` | API | GitHub OAuth App client secret. |
| `GITHUB_CALLBACK_URL` | API | OAuth callback. Local default: `http://localhost:3000/auth/github/callback`. |
| `GITHUB_APP_ID` | API, GitHub service | GitHub App ID. |
| `GITHUB_APP_PRIVATE_KEY` | API, GitHub service | GitHub App private key (PEM). Escape newlines as `\n` in `.env`. |
| `GITHUB_APP_SLUG` | API | GitHub App slug, `mitig8it` by default. |
| `GITHUB_WEBHOOK_SECRET` | API, GitHub service | Webhook HMAC secret. The GitHub service reads it as `WEBHOOK_SECRET` when that is unset. |
| `GITHUB_SERVICE_INTERNAL_SECRET` | API, GitHub service, analysis service | Shared secret sent as `x-internal-secret` on every internal gRPC call. Also protects `/metrics` in production. |
| `FRONTEND_URL` | API, GitHub service, analysis service | CORS and redirect origin. Local default: `http://localhost:5173`. |
| `VITE_API_URL` | Frontend | API base URL used by the Vite build. Local default: `http://localhost:3000`. |

## Optional

| Variable | Used by | Description |
| --- | --- | --- |
| `GITHUB_GRPC_URL` | API | GitHub service gRPC address. Default `github-service:50051`. |
| `ANALYSIS_GRPC_URL` | API | Analysis service gRPC address. Default `analysis-service:50052`. |
| `ANALYSIS_SERVICE_INTERNAL_SECRET` | API, analysis service | Separate secret for analysis calls. Falls back to `GITHUB_SERVICE_INTERNAL_SECRET`. |
| `METRICS_AUTH_TOKEN` | API, GitHub service | Separate token for `/metrics`. Falls back to `GITHUB_SERVICE_INTERNAL_SECRET`. |
| `LLM_PROVIDER` | Analysis service | Tier 3 provider: `openai`, `gemini` or `openai_compatible`. Tier 3 is off without a key. |
| `LLM_MODEL` / `LLM_TRIAGE_MODEL` | Analysis service | Tier 3 model. Defaults to `gemini-2.5-flash-lite` for `gemini` and `gpt-4o-mini` otherwise. |
| `LLM_API_KEY` | Analysis service | Tier 3 API key. |
| `LLM_BASE_URL` | Analysis service | Required only for `openai_compatible`. |
| `GEMINI_API_KEY` / `OPENAI_API_KEY` | Analysis service | Provider-specific fallback keys for local development. A key alone never enables sending repository source to the profiler. |
| `REPO_PROFILER_LLM_ENABLED` | API | Turns on model interpretation of the repository profile. Has no effect unless `REPO_PROFILER_ALLOW_SOURCE_EXPORT` is also `true`. Default `false`. |
| `REPO_PROFILER_ALLOW_SOURCE_EXPORT` | API | Consent to send redacted repository snippets to the profiler's provider. Default `false`. |
| `REPO_PROFILER_LLM_MODEL` | API | Exact model ID for repository profiling. There is no default model. |
| `WEBHOOK_URL` | GitHub service | Public base URL used to log the webhook address in local testing. |

## Production

Production runs on AWS ([aws.md](../deployment/aws.md)). Values reach the containers in three ways:

- `infrastructure/aws/host/docker-compose.yml` sets the non-secret values: `NODE_ENV`, the
  internal gRPC addresses, `SERVICE_MODE=grpc`, `AUTO_MIGRATE=false` and
  `REMEDIATION_ENABLED=false`. Values set there override the env files.
- SSM Parameter Store holds every credential under `/mitig8it/prod/<service>/<NAME>`. On each
  deploy `render-env.sh` writes them to `/opt/mitig8it/env/<service>.env` on the host. To rotate
  one value, run `bash infrastructure/aws/set-secrets.sh --only NAME`, then redeploy.
- GitHub Actions repository variables hold the deploy role ARN, instance ID, bucket names,
  CloudFront distribution ID and host names. GitHub holds no AWS credentials: the deploy
  workflow authenticates through OIDC.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `Missing required env vars` | Run `./scripts/validate-env.sh` and replace the placeholders in `.env`. |
| API cannot reach Postgres outside Docker | Make sure `DATABASE_URL` uses `localhost:5432` and Postgres is running. |
| GitHub service exits on missing `WEBHOOK_SECRET` | Set `GITHUB_WEBHOOK_SECRET`. |
| Internal calls fail with `UNAUTHENTICATED` | The `x-internal-secret` values differ between the API and the called service. See [internal-grpc-auth.md](../runbooks/internal-grpc-auth.md). |
| `/metrics` returns `401` in production | Send `x-internal-secret` with `METRICS_AUTH_TOKEN` or `GITHUB_SERVICE_INTERNAL_SECRET`. |
| OAuth callback fails | Make sure `GITHUB_CALLBACK_URL` matches the callback URL in the GitHub OAuth App. |
| Webhooks do not arrive locally | Point the GitHub App webhook URL at a public tunnel that forwards to `http://localhost:3000/webhooks/github`. |
