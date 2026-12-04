# CI/CD Pipeline

How code goes from a push to running in production. This is the high-level overview; for deploy mechanics (secrets, targets, setup, rollback) see [AWS](./aws.md).

## Overview

The pipeline has two stages:

1. **CI** (`.github/workflows/ci.yml`): the gate. Tests and security scans run on every PR and every push to `main`. Nothing is deployed here.
2. **Deploy** (`.github/workflows/deploy-aws.yml`): runs automatically after `CI` succeeds on a push to `main`, or by hand from `main`.
   It requires a successful CI run for the exact commit it deploys. There is no staging
   environment.

```mermaid
flowchart TD
  Trigger[PR or push to main] --> CI[ci.yml: security scans, dependency audits, tests, docker build]
  CI -->|success for exact commit| Deploy[deploy-aws.yml]
  CI -->|any job fails| Stop[Stop, nothing deploys]

  Deploy --> Build[Build four images, push to ECR]
  Build --> Backend[SSM runs deploy.sh on EC2: migrations, runtime role, compose up, health wait]
  Backend --> Smoke[api.mitig8it.com/health]
  Smoke --> FE[Frontend build to S3, CloudFront invalidation, smoke]
```

Every release deploys every component from the same commit. The workflow has one
concurrency group, so deploys never overlap.

## Stage 1: CI (the gate)

`ci.yml` triggers on any PR and any push to `main`. Every job runs in parallel, and **all must pass** or nothing deploys.

| Job | Purpose |
|---|---|
| `security-gitleaks` | Scans git history for leaked secrets. |
| `dependency-review` | PR-only. Flags newly added libraries with known high-severity vulnerabilities. |
| `frontend-checks` | Frontend: install, lint, test, build. |
| `api-tests` | API service: install, lint, test, migration verification. |
| `github-service-tests` | GitHub service: install, lint, test. |
| `analysis-tests` | Analysis service (Python): install, bandit, pytest. |
| `remediation-integration-tests` | API service remediation integration suite against a disposable database. |
| `remediation-github-tests` | GitHub adapter remediation subset, including HTTP and gRPC transport parity. |
| `remediation-browser-tests` | Playwright remediation panel scenarios against the real Vite app with fixture API responses. |
| `docker-build` | Builds each backend image to confirm it is buildable. Does not push or deploy. |
| `ci-required` | Aggregator. The deploy workflows key on the CI run's own conclusion rather than on this job; the Dependabot auto-merge workflow keys on this check by name. No branch rule requires it today. |

A separate `remediation.yml` workflow runs the remediation safety checks: the repair service pytest suite, the offline fixture and release evaluator gate, `terraform fmt -check`, `terraform validate` with no backend, and a Kustomize render with throwaway digests and private CIDRs. It never plans against a backend, never applies, and never runs `kubectl apply`. A daily `security-audit.yml` runs `npm audit` and `pip-audit`. They live there rather than in the
required gate on purpose: they query an advisory feed that changes without the code changing, so an
advisory published overnight used to turn every open pull request red for a reason its author could
not act on. A scheduled job reports the same drift without blocking work that did not cause it.

CI does not push images or deploy anything. It only proves the code is safe and the images build.

## Stage 2: Deploy

`Deploy AWS` starts when `CI` succeeds on a push to `main`, or when an operator dispatches it
from `main`, optionally with a commit SHA. The workflow
resolves the SHA and stops unless CI succeeded for it. It then enforces the packaged
quality-readiness evidence in compatibility mode, builds the four backend images, and pushes them to ECR tagged
with the full SHA. SSM Run Command runs `deploy.sh <sha>` on the EC2 host, which runs the
migrations and runtime-role checks, starts the compose stack, and waits for every container
to be healthy. The frontend is built, uploaded to S3 and served through CloudFront only after
the backend answers `/health`.

There is no staged or candidate release. `deploy.sh` replaces the containers in place, and
the frontend is live as soon as the CloudFront invalidation finishes.
[The rollback runbook](../runbooks/rollback.md) covers recovery from a bad release.

| Component | Target |
|---|---|
| Frontend | S3 bucket behind CloudFront (`www.mitig8it.com`) |
| API service | `api` container on the EC2 host, behind Caddy (`api.mitig8it.com`) |
| GitHub service | `github` container on the EC2 host |
| Analysis service | `analysis` container on the EC2 host |
| Remediation service | image built and pushed, not started in production |

## Key design choices

- **CI gates deploy.** The deploy verifies CI for its exact commit.
- **Atomic release scope.** Every release deploys all components. This avoids
  mixed RPC contracts, database expectations, and frontend/backend versions.
- **Serialization.** Repeat deploys do not overlap.
- **Deploy the tested commit.** Every job checks out the resolved SHA, not a moving branch tip.
- **No stored cloud keys.** The workflow assumes an AWS role through GitHub OIDC; runtime secrets come from SSM Parameter Store on the host.
- **SHA-pinned actions.** Every action is pinned to a commit SHA to guard against supply-chain tampering.
- **Health before frontend.** Every container must pass its health check and the API must
  answer `/health` before the frontend deploys.
- **Fail-closed AI release evidence.** The current strict production report is not ready,
  so a production deploy intentionally stops until rule and repair evidence meets policy.
