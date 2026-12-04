# CI/CD pipeline

This page describes how code goes from a pull request to running in production, and what every
GitHub Actions workflow in `.github/workflows/` does. It is for contributors who want to know which
checks a change must pass, and for the operator who deploys. Deploy mechanics (targets, secrets,
setup, rollback) are in [aws.md](aws.md).

## Overview

There are two stages:

1. **CI** (`ci.yml`): tests, security scans and image builds on every pull request and every push
   to `main`. Nothing is deployed.
2. **Deploy** (`deploy-aws.yml`): runs automatically after `CI` succeeds on a push to `main`, or by
   hand from `main`. It requires a successful CI run for the exact commit it deploys. There is no
   staging environment.

```mermaid
flowchart TD
  Trigger[PR or push to main] --> CI[ci.yml: security scans, tests, docker build]
  CI -->|success for exact commit| Deploy[deploy-aws.yml]
  CI -->|any job fails| Stop[Stop, nothing deploys]

  Deploy --> Gate[Quality evidence gate, compatibility mode]
  Gate --> Build[Build three images, push to ECR]
  Build --> Backend[SSM runs deploy.sh on EC2: migrations, runtime role, compose up, health wait]
  Backend --> Smoke[api.mitig8it.com/health]
  Smoke --> FE[Frontend build to S3, CloudFront invalidation, smoke]
```

Every deploy ships every component from the same commit. The workflow has one concurrency group,
so deploys never overlap.

## Stage 1: CI

`ci.yml` runs on every pull request and on pushes to `main`. Its jobs run in parallel.

| Job | Purpose |
|---|---|
| `security-gitleaks` | Scans git history for leaked secrets. |
| `dependency-review` | Pull requests only. Flags newly added dependencies with known high-severity vulnerabilities. |
| `frontend-checks` | Frontend: install, lint, test, build. |
| `api-tests` | API service: install, lint, test, migration verification. |
| `github-service-tests` | GitHub service: install, lint, test. |
| `analysis-tests` | Analysis service: bandit, pytest, then the rule publication gate and the quality report (`--report-only`, so it does not fail CI). |
| `docker-build` | Builds every service image, including the remediation sandbox broker and runner, to prove they build. Nothing is pushed. |
| `remediation-integration-tests` | API service remediation integration suite against a disposable Postgres. |
| `remediation-github-tests` | GitHub service remediation contract tests. |
| `remediation-browser-tests` | Playwright remediation panel scenarios against the Vite app with fixture API responses. |
| `ci-required` | `Required CI`: passes only when every job above passed. The Dependabot auto-merge workflow waits on this check by name; `Deploy AWS` checks the CI run's own conclusion. |

## Stage 2: Deploy

`Deploy AWS` starts when `CI` succeeds on a push to `main`, or when an operator dispatches it from
`main`, optionally with a commit SHA. The workflow:

1. Resolves the full SHA and stops unless a CI run on `main` succeeded for it.
2. Runs the quality evidence gate (`.github/actions/quality-readiness`) in compatibility mode: the
   rule-quality gate must pass, legacy rules without independent evidence may ship, and the strict
   result is printed without blocking. See
   [production-readiness.md](../production-readiness.md#the-quality-gate).
3. Builds the api, github and analysis images and pushes them to ECR, tagged with the
   full SHA.
4. Uses SSM Run Command to run `deploy.sh <sha>` on the EC2 host. That script runs migrations,
   provisions and verifies the runtime database role, starts the compose stack, and waits for every
   container to be healthy.
5. Builds the frontend, uploads it to S3 and invalidates CloudFront, only after the API answers
   `/health`.

There is no staged or candidate release. `deploy.sh` replaces the containers in place, and the
frontend is live as soon as the CloudFront invalidation finishes.
[The rollback runbook](../runbooks/rollback.md) covers recovery from a bad release.

| Component | Target |
|---|---|
| Frontend | S3 bucket behind CloudFront (`www.mitig8it.com`) |
| API service | `api` container on the EC2 host, behind Caddy (`api.mitig8it.com`) |
| GitHub service | `github` container on the EC2 host |
| Analysis service | `analysis` container on the EC2 host |
| Remediation service | Not built or deployed on AWS |

## Other workflows

| Workflow | Trigger | What it does |
|---|---|---|
| `remediation.yml` | Pull requests and pushes to `main` that touch remediation paths; manual | Remediation service pytest suite, the offline fixture and release evidence evaluator (it deploys nothing), a Kustomize render of the Kubernetes template with non-production values, and a parse of all remediation YAML. It never runs `kubectl apply`. |
| `security-audit.yml` | Daily schedule; manual | `npm audit` and `pip-audit`. Kept out of CI because advisory feeds change without the code changing, and a new advisory should not turn every open pull request red. |
| `recall-ratchet.yml` | Pull requests that touch rules or scanning code; manual | Scans the 23 repositories of the vulnerable corpus and fails if a labelled vulnerability detected in the baseline is no longer detected. |
| `action-build.yml` | Pull requests that touch the Action or what it bundles; pushes to `main` | The Action's unit tests, an image build through `action/build-image.sh` (never pushed), and actionlint over the workflows. |
| `mitig8it-self-review.yml` | Pull requests | Runs the Action (`uses: ./action`, `fail-on: none`) on this repository's own pull requests. Skipped for forks, whose token cannot post. |
| `release.yml` | `v*.*.*` tag push; manual (dry run by default) | Builds, tests, attests and publishes the Action image and creates the release. See [releasing.md](../releasing.md). |
| `dco.yml` | Pull requests | Checks every commit has a `Signed-off-by` line matching its author. |
| `dependabot-automerge.yml` | Dependabot pull requests | Squash-merges low-risk Dependabot updates once `Required CI` passes. Ungrouped major bumps are left for a human. |
| `auto-update-pr-branches.yml` | CI success on `main`; manual | Updates pull requests labelled `ready-to-merge` with `main`. A manual run updates every open pull request. Fork pull requests are skipped. |

## Design choices

- **CI gates deploy.** The deploy checks CI for its exact commit.
- **One release scope.** Every deploy ships all components, which avoids mixed RPC contracts,
  database expectations and frontend/backend versions.
- **No overlap.** Deploys are serialized.
- **Deploy the tested commit.** Every job checks out the resolved SHA, not a moving branch tip.
- **No stored cloud keys.** The workflow assumes an AWS role through GitHub OIDC. Runtime secrets
  come from SSM Parameter Store on the host.
- **Pinned actions.** Third-party actions are pinned to a commit SHA.
- **Health before frontend.** Every container must be healthy and the API must answer `/health`
  before the frontend deploys.
- **Quality evidence fails closed.** A production deploy stops while the strict quality report is
  not ready.
