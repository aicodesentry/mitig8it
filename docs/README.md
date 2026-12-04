# Documentation

All project Markdown documentation, except the root [README](../README.md), lives under this directory.

## Getting Started

- [Local Development](getting-started/local-dev.md)
- [Environment Variables](getting-started/environment.md)
- [GitHub App Setup](getting-started/github-app.md)
- [GitHub Action](getting-started/github-action.md)
- [Repository Configuration](getting-started/configuration.md)

## Releasing

- [Releasing](releasing.md), the versioning policy, the owner's steps, and the Marketplace answer
- [Changelog](../CHANGELOG.md)

## Validation and design

- [Validation index](validation/README.md), with the reference output of `make bench`
- [Prove before post](design/prove-before-post.md)
- [System overview](reference/system-overview.md), the component by component reference

## Architecture

- [Architecture Overview](architecture/overview.md)
- [Security Guardrails](architecture/security-guardrails.md)
- [Known Limitations](architecture/limitations.md)
- [Known Engineering Debt](architecture/known-debt.md)
- [Agentic Remediation Ledger](architecture/agentic-remediation-progress.md)

## Runbooks

- [Observability](runbooks/observability.md)
- [Remediation Operations](runbooks/remediation.md)
- [Rollback](runbooks/rollback.md), how to undo a bad deploy and what a migration makes impossible
- [Internal gRPC Authentication](runbooks/internal-grpc-auth.md), client-first rollout and service-boundary verification
- [Runtime Database Role](runbooks/runtime-database-role.md), provisioning, credential separation, and RLS verification

## Deployment

- [CI/CD Pipeline](deployment/ci-cd-pipeline.md)
- [AWS](deployment/aws.md), targets, release flow, one-time setup, secrets, rollback
- [P0 Rollout](deployment/p0-rollout.md)
- [P1 Rollout](deployment/p1-rollout.md)

## Services

- [Frontend](services/frontend.md)
- [API Service](services/api-service.md)
- [GitHub Service](services/github-service.md)
- [Analysis Service](services/analysis-service.md)

## Operations

- [Scripts](operations/scripts.md)
- [Benchmarks](operations/benchmarks.md)
- [Observability](operations/observability.md)

## Contributors

- [Contributing](../CONTRIBUTING.md), the one to read first
- [Good first issues](contributing/good-first-issues.md)
- [Contributor Guidelines](contributors/guidelines.md), the older short guide

## History

- [Dated reviews and work packages](history/README.md), kept as written
