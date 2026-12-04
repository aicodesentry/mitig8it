# Local development

This guide is for contributors who want to run mitig8it on their own machine. It covers the
Docker Compose stack, running one service on its own, the test suites, and testing real GitHub
webhooks. Environment variables are described in [environment.md](environment.md).

## Prerequisites

- Docker with Compose.
- Node.js 22 or later, for running the frontend, API or GitHub service outside Docker.
- Python 3.11, for running the analysis service outside Docker (the remediation service image
  uses Python 3.12).
- A GitHub OAuth App and a GitHub App, only if you want the full sign-in and webhook flow. See
  [github-app.md](github-app.md).

## Start the stack

```bash
./scripts/setup-local-dev.sh
./scripts/install-git-hooks.sh
./scripts/validate-env.sh
docker compose up --build
```

`setup-local-dev.sh` creates `.env` from `.env.example` if it does not exist and generates the
local-only secrets. Add real GitHub credentials to `.env` before you try the sign-in or webhook
flow.

| Component | URL |
| --- | --- |
| Frontend | `http://localhost:5173` |
| API service | `http://localhost:3000` (health: `/health`) |
| Prometheus | `http://localhost:9090` |

The GitHub service (`github-service:50051`) and the analysis service (`analysis-service:50052`)
are gRPC servers reachable only on the Compose network. The API calls them over gRPC with the
shared `x-internal-secret`. See [internal-grpc-auth.md](../runbooks/internal-grpc-auth.md).

## What Compose starts

`docker compose up --build` with no service names starts all eleven services:

| Service | Notes |
| --- | --- |
| `postgres` | `postgres:15-alpine`, initialised by `infrastructure/docker/postgres/init.sql`. |
| `api-service` | Host port 3000. Creates the schema on startup in local development. |
| `api-worker` | Same image, runs `node src/workers/index.js` for remediation job stages. |
| `github-service` | gRPC, Compose network only. |
| `analysis-service` | gRPC, Compose network only. |
| `remediation-service` | Host port 8002. |
| `remediation-worker` | Same image, runs `python -m src.worker`. |
| `sandbox-broker` | Host port 8003. |
| `otel-collector` | Ports 4317 and 4318. Prints redacted traces to stdout and keeps nothing. |
| `frontend` | Host port 5173. |
| `prometheus` | Host port 9090. |

To work on part of the system, name the services you need. For example, the remediation path:

```bash
docker compose build remediation-service remediation-worker sandbox-broker
docker compose up api-service api-worker remediation-service remediation-worker sandbox-broker otel-collector
```

Compose leaves `REMEDIATION_ENABLED` false, so every remediation capability stays off until you
turn it on, and the `REPAIR_LLM_*` settings are empty, so the repair loop abstains instead of
calling a model. Both sandbox attestation gates are false and must stay false: this stack has no
isolation that could justify them. See the
[remediation service README](../../services/remediation-service/README.md) and the
[remediation runbook](../runbooks/remediation.md).

## Common commands

```bash
docker compose up --build      # start or rebuild everything
docker compose down            # stop
docker compose down -v         # stop and delete the Postgres and Prometheus volumes
./scripts/validate-env.sh      # check the required variables in .env
./scripts/health-check.sh      # check service health
./scripts/e2e-happy-path.sh    # local end-to-end smoke test
```

Every script in `scripts/` is described in [scripts/README.md](../../scripts/README.md).

## Run one service outside Docker

Use this when you are changing one service and want faster restarts. The Node services load the
root `.env` themselves.

```bash
# Frontend
cd frontend && npm install && npm run dev

# API
cd services/api-service && npm install && npm run dev

# GitHub service, in gRPC mode as the API uses it
cd services/github-service && npm install && SERVICE_MODE=grpc npm run dev
```

The analysis service does not read `.env` itself, so export it first:

```bash
set -a; source .env; set +a
cd services/analysis-service
pip install -r src/requirements.txt
python src/analysis_grpc_server.py          # gRPC server, port 50052
uvicorn src.main:app --reload --port 8001   # HTTP app, used by benchmarks and scripts
```

When the API runs outside Docker, point it at the gRPC servers with `GITHUB_GRPC_URL` and
`ANALYSIS_GRPC_URL` (for example `localhost:50051` and `localhost:50052`).

## Tests

```bash
cd frontend && npm run lint && npm test && npm run build
cd services/api-service && npm run lint && npm test
cd services/github-service && npm run lint && npm test
cd services/analysis-service/src && pip install -r requirements-test.txt && pytest tests -q
cd services/remediation-service && pip install -r requirements-test.txt && python -m pytest tests
```

Suites that need a disposable database, a browser, or the benchmark harness:

```bash
cd services/api-service && npm run test:integration:remediation
cd services/api-service && npm run test:integration:access
cd services/api-service && npm run test:integration:lifecycle
cd services/api-service && npm run test:integration:purge
cd services/api-service && npm run test:integration:transport
cd services/api-service && npm run test:integration:runtime-role
cd services/github-service && npm run test:remediation
cd frontend && npm run test:remediation-browser     # Playwright, fixtures only
python benchmarks/remediation/evaluate.py --suite seed
python -m unittest benchmarks.remediation.tests.test_evaluate
```

`make test` runs every suite and `make bench` runs the precision gates and the evaluation corpus.
See [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Metrics and traces

Local Prometheus is configured in
[infrastructure/prometheus/prometheus.yml](../../infrastructure/prometheus/prometheus.yml). The
compose `otel-collector` receives traces from the API, the API worker and the repair service. What
is collected in production is described in the [observability runbook](../runbooks/observability.md).

## Test with real GitHub webhooks

1. Start the API locally.
2. Open a public tunnel to `http://localhost:3000`.
3. Set your development GitHub App's webhook URL to `<tunnel-url>/webhooks/github`.
4. Use the same secret in the GitHub App and in `GITHUB_WEBHOOK_SECRET`.
5. Open a pull request on a repository where the App is installed.

`scripts/live-suggestion-validation.sh` creates a temporary branch and pull request and waits for
the review:

```bash
TARGET_REPO=owner/repo ./scripts/live-suggestion-validation.sh
```
