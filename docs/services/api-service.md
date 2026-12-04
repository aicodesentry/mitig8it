# api-service

This page describes the api-service (`services/api-service`), the Express control plane of mitig8it. It is for contributors who change the API, its queue worker, or its database scripts. It covers what the service does, how it reaches the other services, its main environment variables, and how to run and test it.

## What it does

- Signs users in with GitHub OAuth and issues the `__session` cookie. See [user authentication](../flows/user-authentication.html).
- Receives GitHub webhooks at `POST /webhooks/github`, verifies the signature, and de-duplicates deliveries.
- Queues pull request analysis in the `analysis_runs` table and processes the queue in the background.
- Orchestrates each run: fetches changed files from github-service, sends them to analysis-service, and publishes the review back through github-service.
- Serves the dashboard API: installations, repositories, pull requests, findings, suppressions, reports and webhook events.
- Owns the PostgreSQL schema: migrations and the restricted runtime database role.
- Exposes `GET /health` and Prometheus metrics on `GET /metrics`.

## How it reaches the other services

The API is the only caller of github-service and analysis-service. It uses gRPC only, plaintext on the private compose network, with the shared secret in the `x-internal-secret` metadata of every call. The contract is in the [internal gRPC runbook](../runbooks/internal-grpc-auth.md) and the proto files in `proto/`.

| Dependency | Target variable | Local compose | Production | Secret |
|---|---|---|---|---|
| github-service | `GITHUB_GRPC_URL` | `github-service:50051` | `github:8080` | `GITHUB_SERVICE_INTERNAL_SECRET` |
| analysis-service | `ANALYSIS_GRPC_URL` | `analysis-service:50052` | `analysis:8080` | `ANALYSIS_SERVICE_INTERNAL_SECRET`, falling back to `GITHUB_SERVICE_INTERNAL_SECRET` |

`GET /internal/dependencies` calls the authenticated `HealthCheck` RPC on both services and returns 200 only if both answer. `POST /internal/analysis-queue/tick` wakes the queue worker and returns queue stats. Both require `x-internal-secret` equal to `GITHUB_SERVICE_INTERNAL_SECRET`.

## Main endpoints

| Path | Purpose |
|---|---|
| `GET /`, `GET /health` | Liveness |
| `GET /metrics` | Prometheus metrics. In production it requires `x-internal-secret` equal to `METRICS_AUTH_TOKEN` or `GITHUB_SERVICE_INTERNAL_SECRET`. |
| `/auth/*` | OAuth sign-in, `GET /auth/me`, `POST /auth/logout` |
| `POST /webhooks/github` | GitHub App webhooks |
| `/api/installations`, `/api/repositories`, `/api/reports`, `/api/webhooks/events` | Dashboard data |
| `/api/...` | Findings, pull requests, suppressions and remediation routes from `src/routes/` |
| `/api/analysis/*` | Playground analysis, limited to five per user per day |
| `/internal/*` | The internal endpoints above |

Unsafe requests (`POST`, `PUT`, `PATCH`, `DELETE`) that carry the session cookie must send `X-CSRF-Protection: 1` and come from an allowed origin. `/api` is rate limited to 400 requests per 10 minutes and `/auth` to 20 per 15 minutes.

## Environment variables

The full list is in [environment.md](../getting-started/environment.md). The ones you will meet first:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection. In production this is the restricted runtime login. |
| `DATABASE_MIGRATION_URL` | Owner credential, used only by `db:provision-runtime` during a deploy. Never give it to a running API. |
| `JWT_SECRET` | Signs the session JWT and the OAuth `state`. |
| `ENCRYPTION_KEY` | 64 hex characters. Encrypts stored GitHub tokens. |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_CALLBACK_URL` | GitHub OAuth. |
| `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_APP_SLUG` | GitHub App identity. |
| `GITHUB_WEBHOOK_SECRET` | Verifies webhook signatures. |
| `GITHUB_SERVICE_INTERNAL_SECRET`, `ANALYSIS_SERVICE_INTERNAL_SECRET` | Internal call secrets. |
| `GITHUB_GRPC_URL`, `ANALYSIS_GRPC_URL` | gRPC targets (`host:port`). |
| `FRONTEND_URL` | Allowed origin and the base of OAuth redirects. |
| `AUTO_MIGRATE` | Run migrations at startup. Production sets `false` and refuses `true`. |
| `ANALYSIS_QUEUE_CONCURRENCY` | Runs processed at once. Default `1`. |
| `ANALYSIS_QUEUE_POLL_INTERVAL_MS` | Queue poll interval. Default `5000`. |
| `ANALYSIS_QUEUE_STALE_MINUTES` | When a claimed run counts as stale. Default `20`. |
| `REMEDIATION_ENABLED` | Remediation kill switch, `false` in production. See the [remediation runbook](../runbooks/remediation.md). |

## Database role

In production the API and the standalone worker refuse to start unless `DATABASE_URL` is a non-owning login with `NOBYPASSRLS`, no elevated attributes or role memberships, read-only migration history, and forced row-level security on the remediation tenant tables. `deploy.sh` runs migrations with the owner credential, then provisions and verifies the runtime role. See the [runtime database role runbook](../runbooks/runtime-database-role.md).

## Run locally

From the repository root, `docker compose up` starts the API on `http://localhost:3000` with Postgres, github-service and analysis-service. See [local development](../getting-started/local-dev.md).

To run the API on its own:

```bash
cd services/api-service
npm install
npm run dev
```

It listens on `PORT` (default `3000`) and loads the repository root `.env` as a fallback.

## Test

```bash
cd services/api-service
npm run lint
npm test
```

The integration suites need a database: `npm run test:integration:access`, `test:integration:lifecycle`, `test:integration:remediation`, `test:integration:purge`, `test:integration:transport` and `test:integration:runtime-role`.

Database scripts: `npm run db:migrate`, `db:verify`, `db:provision-runtime` and `db:verify-runtime`.
