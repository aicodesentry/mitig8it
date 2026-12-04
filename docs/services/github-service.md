# github-service

This page describes the github-service (`services/github-service`), which holds the GitHub App credentials and performs every GitHub write mitig8it makes on a repository. It is for contributors who change how mitig8it reads pull requests or publishes reviews. It covers what the service does, how the API reaches it, its environment variables, and how to run and test it.

## What it does

- Creates GitHub App installation tokens.
- Fetches pull request changed files and file contents.
- Posts the mitig8it review: the summary comment, inline comments and check runs.
- Retires its own inline comments for findings a newer analysis no longer reports, matched by fingerprint, keeping any that carry a published verified fix.
- Runs the remediation GitHub operations (snapshot, check run, comment, fix sections). Remediation is off in production.

The RPCs are defined in `proto/github.proto` (package `mitig8it.github.v1`).

## How the API reaches it

The api-service is the only caller. It uses gRPC only, plaintext on the private compose network. Every application RPC, including `HealthCheck`, requires one `x-internal-secret` metadata value equal to `GITHUB_SERVICE_INTERNAL_SECRET`. A wrong or missing value returns `UNAUTHENTICATED`; if the server has no secret configured, every application RPC returns `UNAVAILABLE`. Only the standard `/grpc.health.v1.Health/Check` probe works without the secret, so container health checks can call it. See the [internal gRPC runbook](../runbooks/internal-grpc-auth.md).

| Where | Mode | Address |
|---|---|---|
| Local compose | gRPC | `github-service:50051` |
| Production | `SERVICE_MODE=grpc` | `github:8080` |

The gRPC server listens on `GITHUB_GRPC_PORT`, then `PORT`, then `50051`.

### The Express app

When `SERVICE_MODE` is not `grpc`, the service starts an Express app instead, on `PORT` (default `3002`). Set `ENABLE_GRPC_SERVER=true` to run the gRPC server alongside it. The Express app serves:

- `GET /health` and `GET /health/github-app` (checks that an installation token can be created).
- `GET /metrics`. In production it requires `x-internal-secret` equal to `METRICS_AUTH_TOKEN` or `GITHUB_SERVICE_INTERNAL_SECRET`.
- `POST /webhooks/github` for direct webhook testing, plus `/webhooks/register` and `/webhooks/unregister`.

Production does not run the Express app. GitHub webhooks for the App go to the api-service.

## Environment variables

| Variable | Purpose |
|---|---|
| `GITHUB_SERVICE_INTERNAL_SECRET` | Shared secret for every application RPC. Required. |
| `GITHUB_APP_ID` | GitHub App ID. |
| `GITHUB_APP_PRIVATE_KEY` | GitHub App private key (PEM; `\n` escapes are accepted). |
| `WEBHOOK_SECRET` | Webhook signature secret for the Express app. Falls back to `GITHUB_WEBHOOK_SECRET`. Required in Express mode. |
| `SERVICE_MODE` | `grpc` runs the gRPC server only. |
| `GITHUB_GRPC_PORT`, `PORT` | Listen ports, as above. |
| `DATABASE_URL` | Used only by the Express webhook registration routes. |

In production the secrets come from SSM under `/mitig8it/prod/github/`. See [AWS deployment](../deployment/aws.md).

## Run locally

From the repository root, `docker compose up` starts it as part of the stack. See [local development](../getting-started/local-dev.md).

To run it on its own:

```bash
cd services/github-service
npm install
SERVICE_MODE=grpc npm run dev
```

It loads its own `.env`, then the repository root `.env` as a fallback.

## Test

```bash
cd services/github-service
npm run lint
npm test
```

`src/__tests__/grpcInternalAuth.test.js` starts a real loopback gRPC server and checks that every registered application method rejects a missing, wrong or duplicated secret.
