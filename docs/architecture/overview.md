# Architecture overview

This page describes how mitig8it is built: the services, how a pull request moves through them,
how they talk to each other, where data lives, and the known limitations. It is the starting point
for contributors and operators. Each service has its own page under [docs/services/](../services/),
and the remediation service is documented in its
[README](../../services/remediation-service/README.md).

## What it does

mitig8it is a GitHub App that reviews pull requests for security issues. It receives webhooks,
analyzes the changed files with a three-tier detection pipeline, stores findings in PostgreSQL,
and posts inline comments and a check run back to GitHub. The same pipeline also ships as a
[GitHub Action](../../action/README.md) that runs in the user's own runner and stores nothing.

The App can also generate fixes (remediation): it writes a patch, proves it with a regression test
that fails on the original code and passes on the patched code, and posts the fix as a suggestion
under the finding. Remediation is off in production. The App never commits or merges: applying a
fix is a human clicking GitHub's **Commit suggestion** button.

```mermaid
flowchart LR
  GitHub[GitHub] -- webhooks --> API[API service]
  UI[Frontend] -- HTTPS --> API
  API --> DB[(PostgreSQL)]
  API -- gRPC --> GH[GitHub service]
  API -- gRPC --> Analysis[Analysis service]
  API -. HTTP, opt-in .-> Repair[Remediation service]
  Repair -.-> Broker[Sandbox broker]
  GH -- REST --> GitHub
```

## Components

| Component | Path | Local address | Role |
| --- | --- | --- | --- |
| Frontend | `frontend/` | `localhost:5173` | React and Vite dashboard: onboarding, repositories, pull request reports, findings, suppressions. |
| API service | `services/api-service/` | `localhost:3000` | Control plane: sign-in, GitHub OAuth, webhook ingest, persistence, analysis orchestration, remediation policy, dashboard REST API, migrations. |
| API worker | `services/api-service/` (`node src/workers/index.js`) | none | Runs remediation job stages, outbox dispatch and reconciliation. |
| GitHub service | `services/github-service/` | `github-service:50051` (gRPC) | GitHub App adapter: fetches changed files and snapshots, posts reviews, comments and check runs. |
| Analysis service | `services/analysis-service/` | `analysis-service:50052` (gRPC) | Detection: tier 1 regex and dependency rules, tier 2 OpenGrep rules, optional tier 3 model triage. |
| Remediation service | `services/remediation-service/` | `localhost:8002` | Turns a snapshot and confirmed findings into verified repair candidates. Proposes patches only. |
| Remediation worker | `services/remediation-service/` (`python -m src.worker`) | none | Runs durable repair jobs. |
| Sandbox broker | `services/remediation-service/Dockerfile.broker` | `localhost:8003` | Runs verification jobs and returns signed evidence. |
| PostgreSQL | Compose service | `localhost:5432` | System of record. Neon in production. |
| Prometheus, OpenTelemetry collector | Compose services | `9090`, `4317`/`4318` | Local metrics and traces only. |

How to run them is in [local-dev.md](../getting-started/local-dev.md).

## Pull request flow

1. GitHub sends `pull_request`, `installation` and related events to `POST /webhooks/github` on
   the API. The API verifies the HMAC signature with `GITHUB_WEBHOOK_SECRET` and deduplicates
   deliveries by `webhook_deliveries.delivery_id`.
2. The API stores the repository and pull request, creates an `analysis_runs` row, and asks the
   GitHub service for the changed files at the head commit. A pull request with more than 200
   analysable changed files is reviewed up to that cap: the first 200 in path order, so the
   selection is the same on every run, and the check run says `Reviewed 200 of N changed files`.
3. The API sends the files to the analysis service. Tier 1 and tier 2 run concurrently and are
   merged in a fixed order. If any tier 2 batch fails, the tier fails closed rather than return a
   partial result. Tier 3 triage runs only when a model is configured, and its failures do not
   block the review.
4. Findings are normalized, clustered, fingerprinted and stored, then filtered by suppressions and
   baseline state. Findings in test code keep their original severity in the evidence but are
   recorded as `info` and do not fail the check run.
5. The API asks the GitHub service to post inline comments and one check run. A re-run edits the
   App's own earlier comments instead of posting new ones.
6. When remediation is enabled, the API queues a repair job for the head's open findings. Each
   verified fix is published under its finding as a suggestion block; a finding with no fix gets a
   one-line reason. The flow, the repair families and the flags are in the
   [remediation service README](../../services/remediation-service/README.md).

## Detection

- **Tier 1:** regex and dependency-risk rules in `services/analysis-service/src/security_rules.py`.
- **Tier 2:** OpenGrep AST rules in `services/analysis-service/src/opengrep_rules/`, all written in
  this repository, because the public rule libraries forbid use in a paid service (see
  [third-party-rules.md](../legal/third-party-rules.md)). JavaScript, TypeScript and Python carry
  most rules; Java, Go, Ruby, PHP, C#, template files and GitHub Actions workflows carry smaller
  sets.
- **Tier 3:** optional model triage, configured with `LLM_PROVIDER` and `LLM_API_KEY`.

A rule posts only if it passes the publication policy. A rule that fails it is quarantined: it
still runs and is counted, but nothing it finds reaches a reviewer. Rule counts, the policy and the
analysis endpoints are in [analysis-service.md](../services/analysis-service.md). The measurements
behind the policy are in [docs/validation/](../validation/README.md).

## Internal communication

The API calls the GitHub service and the analysis service over gRPC only. The definitions are in
`proto/github.proto` and `proto/analysis.proto`. The calls are plaintext on the private Compose
network and authenticated by a shared secret sent as `x-internal-secret` metadata
(`GITHUB_SERVICE_INTERNAL_SECRET`, or `ANALYSIS_SERVICE_INTERNAL_SECRET` for analysis when set).
A missing or wrong secret returns `UNAUTHENTICATED`. See
[internal-grpc-auth.md](../runbooks/internal-grpc-auth.md).

The GitHub service also has an Express app for direct webhook testing, health and metrics, but in
production it runs with `SERVICE_MODE=grpc` and serves gRPC only. The analysis service keeps an
HTTP app (FastAPI, `src/main.py`) for the remediation static-assertion check, benchmarks and
`scripts/e2e-happy-path.sh`. The API calls the remediation service over HTTP, and only when
remediation is enabled.

## Data

PostgreSQL is the source of truth. Schema changes are numbered SQL migrations in
`services/api-service/migrations/`. Main tables:

- Installations and access: `installations`, `users`, `user_installations`, `repositories`,
  `repository_access`.
- Reviews: `pull_requests`, `analysis_runs`, `findings`, `suppressions`, `finding_outcomes`,
  `quality_metrics_daily` (see [finding-outcomes.md](finding-outcomes.md)).
- Ingest and audit: `webhook_deliveries`, `audit_logs`.
- Remediation: `remediation_jobs`, `remediation_candidates`, `remediation_actions` and related
  tables.

Repository access is the intersection of the user's GitHub access and the App installation. In
production the API connects with a restricted role that row-level security applies to (see
[runtime-database-role.md](../runbooks/runtime-database-role.md)). Uninstalling the App deletes the
installation's data (see [data-retention.md](data-retention.md)).

## Security boundaries

- Webhooks are HMAC-verified with `GITHUB_WEBHOOK_SECRET`.
- Dashboard sessions use an `HttpOnly` `__session` cookie signed with `JWT_SECRET`. Mutating
  requests require the `X-CSRF-Protection: 1` header. See the
  [sign-in flow](../flows/user-authentication.html).
- GitHub OAuth tokens are encrypted at rest with `ENCRYPTION_KEY`.
- Internal gRPC calls require `x-internal-secret`. In production, `/metrics` requires it too.
- The App asks for Contents read, Pull requests read and write, Checks read and write, and
  Metadata read. No code path commits to a branch or merges a pull request.

The full list of controls and their state is in [security-guardrails.md](security-guardrails.md).

## Production

Production runs on AWS. One EC2 host runs the `api`, `github` and `analysis` containers with
docker compose behind Caddy (`api.mitig8it.com`). The frontend is in S3 behind CloudFront
(`www.mitig8it.com`). Postgres is on Neon. The remediation service is built but not started.
Deploys are manual through the `Deploy AWS` workflow. Details: [aws.md](../deployment/aws.md).

## Naming

The product was called CodeSentry. A few identifiers keep the old name because changing them needs
a migration or would break users: the GitHub organization `aicodesentry`, the local database name
`codesentry`, the API package name `codesentry-api` and the metric
`codesentry_http_request_duration_seconds`. Use "mitig8it" everywhere else.

## Limitations

- Rules favor precision over recall. A clean review does not mean the code is clean; recall by
  vulnerability class is measured in [docs/validation/](../validation/README.md).
- Dependency checks are pattern-based. They are not a full SBOM or CVE resolver.
- One review covers at most 200 changed files. Findings in files beyond the cap are not reported
  by that run.
- Comment deduplication is by fingerprint and can miss duplicates that are worded differently.
- Dashboard access is per user. It does not model GitHub team membership inside an organization.
- There is no billing or plan enforcement.
- Repair verification runs as ordinary subprocesses with no isolation (`development_unverified`),
  which is one reason remediation is off in production.

Open work is listed in [ROADMAP.md](../../ROADMAP.md). Debt that was left on purpose is in
[known-debt.md](known-debt.md).
