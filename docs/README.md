# mitig8it documentation

This is the index of mitig8it's documentation, grouped by who it is for: people using mitig8it on
their repositories, people changing the code, and people running the hosted service. Start with
the [project README](../README.md) for what mitig8it does.

## Using mitig8it

| Document | What it covers |
| --- | --- |
| [GitHub Action guide](getting-started/github-action.md) | Install the Action, what you see on a pull request, Action or App. |
| [GitHub Action reference](../action/README.md) | Inputs, outputs, permissions, what leaves the runner. |
| [Repository configuration](getting-started/configuration.md) | The `.mitig8it.yml` file. |
| [Prove before post](design/prove-before-post.md) | Why a fix is posted only after a test proves it, and the limits of that proof. |
| [Measurements](validation/README.md) | Every precision, recall and repair measurement, with the run behind it. |
| [Data retention](architecture/data-retention.md) | What the App stores and what uninstalling deletes. |
| [Security policy](../SECURITY.md) | How to report a vulnerability. |
| [Roadmap](../ROADMAP.md) | Open work. |
| [Changelog](../CHANGELOG.md) | What each release contains. |

## Contributing

| Document | What it covers |
| --- | --- |
| [Contributing guide](../CONTRIBUTING.md) | Tests, benchmarks, adding rules, fixtures and repair families, conventions. |
| [Good first issues](contributing/good-first-issues.md) | Bounded starting points. |
| [Local development](getting-started/local-dev.md) | Run the stack and the tests on your machine. |
| [Environment variables](getting-started/environment.md) | Every variable the services read. |
| [Architecture overview](architecture/overview.md) | Services, pull request flow, internal calls, data, limitations. |
| [API service](services/api-service.md) | Control plane, REST API, webhooks, migrations. |
| [GitHub service](services/github-service.md) | GitHub App adapter. |
| [Analysis service](services/analysis-service.md) | Detection tiers, rules and the publication gates. |
| [Remediation service](../services/remediation-service/README.md) | Repair families, verification levels, flags. |
| [Frontend](services/frontend.md) | The dashboard. |
| [Sign-in flow](flows/user-authentication.html) | GitHub OAuth, the session cookie and CSRF. |
| [Security guardrails](architecture/security-guardrails.md) | Every security control and whether it is on. |
| [Finding outcomes](architecture/finding-outcomes.md) | The outcome log and quality metrics tables. |
| [Known engineering debt](architecture/known-debt.md) | Issues left unfixed on purpose, and why. |
| [Benchmarks](../benchmarks/README.md) | The benchmark suites and datasets. |
| [Scripts](../scripts/README.md) | What each script in `scripts/` does and how safe it is to run. |
| [Replay harness](../scripts/replay/README.md) | Replaying the pipeline over real repositories. |
| [Third-party rules](legal/third-party-rules.md) | Why no public rule library is used. |
| [Licensing](legal/licensing.md) | What licence covers what. |
| [Releasing](releasing.md) | Versioning, cutting a release, the Marketplace listing. |

## Operating the hosted service

| Document | What it covers |
| --- | --- |
| [Deployment on AWS](deployment/aws.md) | What runs where, the release workflow, setup, secrets, rollback, cost. |
| [Terraform](../infrastructure/aws/terraform/README.md) | Applying the AWS infrastructure. |
| [CI/CD pipeline](deployment/ci-cd-pipeline.md) | Every workflow and what it gates. |
| [Create the GitHub App](getting-started/github-app.md) | Permissions, webhook events, variables. |
| [Production readiness](production-readiness.md) | The checklist of what must be true before wider use, with evidence. |
| [Observability runbook](runbooks/observability.md) | Logs, metrics, alert definitions. |
| [Rollback runbook](runbooks/rollback.md) | Undoing a bad deploy, and what a migration prevents. |
| [Internal gRPC authentication](runbooks/internal-grpc-auth.md) | The shared-secret contract, checking it, rotating it. |
| [Runtime database role](runbooks/runtime-database-role.md) | The restricted database login and row-level security. |
| [Remediation runbook](runbooks/remediation.md) | Running the remediation service (off in production). |
| [Remediation release evidence](runbooks/remediation-release-evidence.md) | Verifying external review evidence for a repair release. |
| [Remediation infrastructure](../infrastructure/remediation/README.md) | Unapplied sandbox manifests and alert definitions. |
| [Maintainers](../MAINTAINERS.md) | Who owns what. |

## History

[docs/history/](history/README.md) keeps dated reviews, plans and rollout notes as they were
written. They do not describe the current system.
