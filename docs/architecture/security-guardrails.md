# Security guardrails

This page lists the security controls in mitig8it, where each one lives in the code, and whether it is actually in force. It is for reviewers, auditors and contributors who need to know which protections they can rely on and which are missing. It describes the production deployment on AWS (see [AWS deployment](../deployment/aws.md)).

Each item carries a state:

- **Enforced.** The code refuses without it. Nothing to switch on.
- **Provisioned.** The configuration is in this repository but nothing applies or connects it.
- **Not implemented.** Listed because its absence matters, not because it is planned.

## 1. Network and ingress

- **Enforced.** The api-service is the only backend service reachable from outside the host. Production runs on one EC2 instance whose security group allows only ports 80 and 443, and in `infrastructure/aws/host/docker-compose.yml` only the `caddy` container publishes ports. Caddy proxies to `api:3000` and nothing else. CloudFront in front of `www.mitig8it.com` sends `/auth`, `/api` and `/health` to the same API through Caddy, so it adds no second origin. There is no SSH; shell access is SSM Session Manager.
- **Enforced.** analysis-service and github-service publish no ports. They listen for gRPC on the private compose network and are reachable only from other containers on the host. That network is the whole boundary: any container on it can connect, so the internal secret (section 3) is the only check on callers.
- **Enforced.** `POST /webhooks/github` on the api-service is the only webhook route in production. It is mounted behind `express.raw({ type: 'application/json', limit: '10mb' })` in `services/api-service/src/app.js`. github-service has its own webhook receiver plus `/register` and `/unregister`, but production runs it with `SERVICE_MODE=grpc`, so that Express app never listens. Its `/register` handler skips its secret check when the secret is unset (fail-open), which is acceptable only because it is development-only.

## 2. Secrets

- **Enforced by the deployment code.** Every application credential is an SSM Parameter Store `SecureString` under `/mitig8it/prod/<service>/`. On each deploy `infrastructure/aws/host/render-env.sh` writes them to root-only env files and fails the deploy if a required name is missing. The API runtime gets only the restricted `DATABASE_URL`; the owner credential `DATABASE_MIGRATION_URL` is read only by `deploy.sh`. GitHub Actions holds no deploy secrets: it assumes an AWS role through OIDC. The host role can read only its own SSM path, and an instance metadata hop limit of 1 keeps containers from using that role.
- **Enforced for this repository only.** The `Secret scan (Gitleaks)` job in `.github/workflows/ci.yml` runs on every pull request and push, and `.gitignore` excludes every `.env` shape except `.env.example`. The root `docker-compose.yml` carries development-only defaults (`devpass123`, `dev-webhook-secret`, `dev-remediation-internal-secret`) behind `${VAR:-default}`; none is a production value.
- **Mostly not implemented: rotation.** The only rotation tool is `bash infrastructure/aws/set-secrets.sh --only <NAME>`, run by hand, followed by a redeploy. Nothing rotates on a schedule or tracks a secret's age. A new SSM value reaches a container only when the next deploy rewrites its env file. One generated value is written to every copy of `GITHUB_SERVICE_INTERNAL_SECRET` and `ANALYSIS_SERVICE_INTERNAL_SECRET`, which together protect both gRPC boundaries, the API's `/internal` routes and its `/metrics`, so rotating it changes all of them at once. See the [internal gRPC runbook](../runbooks/internal-grpc-auth.md#rotate-the-secret).

## 3. Internal service authentication

- **Enforced on both gRPC servers.** gRPC is the only internal transport. `createInternalGrpcMetadata` in `services/api-service/src/clients/grpcConnection.js` sends `x-internal-secret` on every RPC and refuses to call without a configured secret. github-service wraps every application handler at registration; analysis-service installs `InternalAuthInterceptor` before correlation handling. Both compare in constant time, reject missing, wrong or duplicated credentials with `UNAUTHENTICATED`, and reject every application call with `UNAVAILABLE` when unconfigured. Only `/grpc.health.v1.Health/Check` is open; the application `HealthCheck` RPCs need the secret. Calls are plaintext on the private network, so the secret is the only check. See the [internal gRPC runbook](../runbooks/internal-grpc-auth.md).
- **Enforced.** The API's `/internal` routes apply `ensureInternalAuth` to every route in `services/api-service/src/routes/internal.js`, constant-time and failing closed. This matters because the API is publicly reachable. `/metrics` on the API requires the same header in production (`METRICS_AUTH_TOKEN`, falling back to `GITHUB_SERVICE_INTERNAL_SECRET`).
- **Enforced.** `services/api-service/src/index.js` refuses to start in production without `GITHUB_SERVICE_INTERNAL_SECRET` and `GITHUB_WEBHOOK_SECRET`.
- **Enforced, not live in production.** The remediation service's `require_internal_auth` requires `REMEDIATION_SERVICE_INTERNAL_SECRET` via `secrets.compare_digest` and fails closed with 503. The remediation service does not run in production (section 9).

## 4. Input validation

- **Enforced, fails closed.** `verifyWebhookSignature` in `services/api-service/src/services/githubApp.js` runs before any event is dispatched, requires a `sha256=` `x-hub-signature-256`, compares with `crypto.timingSafeEqual`, and throws when `GITHUB_WEBHOOK_SECRET` is unset, so an unconfigured service rejects every delivery. It covers every event type.
- **Enforced in the database.** The claim in `services/api-service/src/routes/webhooks.js` inserts into `webhook_deliveries` with `ON CONFLICT (delivery_id) DO UPDATE ... WHERE processing_status IN ('failed', 'received')` and treats zero rows as a duplicate; `delivery_id` is `UNIQUE`. The claim and the work share one transaction, so a failed delivery stays retryable.
- **Not implemented: field and batch size limits.** The only bound on a webhook body is the 10 MB `express.raw` limit. An over-width field (for example `pull_requests.title VARCHAR(1000)`) raises a Postgres error that rolls the delivery back instead of being rejected at the edge. The `installation_repositories` handler loops over every added and removed repository with no cap and one query each.
- **Enforced for status and reason; not implemented for UUIDs and severity.** `PATCH /findings/:id/status` rejects any status outside `open`, `dismissed`, `accepted_risk`, `fixed`, and a dismissal reason must pass `normalizeDismissalReason`. `POST /suppressions` requires `repository_id`, `reason`, and a `finding_id` or `fingerprint`, and refuses a fingerprint that contradicts the finding. No route except `reports.js` validates UUID shape, so a malformed id becomes a Postgres cast error and a 500. `severity` on `GET /findings` is not validated. A suppression's `reason` is checked for presence only.

## 5. Authorization and audit

- **Enforced, grant-based.** Every authorization check in the API is the presence of a `(user_id, repository_id)` row in `repository_access`. `repositories.owner_id` is written as `NULL` and never read. Grants are written by `grantRepositoryAccess` in `services/api-service/src/routes/installations.js` from the intersection of the App's access and the user's own GitHub visibility, and revoked by `revokeMissingAccessForInstallation` and the triggers in migration `0010_repository_access_revocation.sql`. The same check covers findings, suppressions, pull requests, analysis runs, reports, webhook events and remediation, and the row-level security policies in migrations `0013`, `0014` and `0022` use it too.
- **Not implemented: roles.** `repository_access.role` is always `'read'` and nothing enforces it. Any user with a grant can read a repository, connect it, change finding status, create and delete suppressions, and request remediation. `middleware/auth.js` only verifies the JWT; there is no central authorization middleware, so each query carries its own check.
- **Enforced for suppressions.** `POST /suppressions` and `DELETE /suppressions/:id` write `suppression.created` and `suppression.deleted` to `audit_logs`.
- **Not implemented for most finding status changes.** Only `updateStatus` (behind `PATCH /api/findings/:id/status`) writes `finding.status.updated`. These change `findings.status` without an audit row:
  - `dismiss`, called from `applySuppressions` on a suppression match (no outcome row either);
  - `markFixed`, called after each analysis for findings no longer reported (writes `finding_outcomes` only);
  - `upsert`, which reopens a `fixed` or suppressed finding on re-detection (no outcome row either);
  - `handleReviewComment` in `findingThreadEvents.js`, a reviewer dismissing on GitHub (writes `finding_outcomes` only);
  - `restoreExpiredSuppressions`, called from the read helpers `listByPullRequest`, `listAll` and `getById`, so a plain `GET /api/findings` can reopen findings and record nothing.

  There is no shared audit helper: `audit()` is private to `db/remediation.js`, and the other writers hand-write their inserts. Inline fix publication is also unaudited (see [known debt](known-debt.md#remediation-evidence-and-audit)).

## 6. Analysis limits and the inline-comment gate

- **Enforced.** Both products review the first 200 changed files in path order and report a `file_cap` limitation rather than refusing the pull request (`FILE_CAP` in `services/github-service/src/services/githubInternalOperations.js`, `MAX_CHANGED_FILES` in `action/orchestrator/pr_scope.py`, pinned together by `action/tests/test_node_parity.py`). The tier 1 time budgets (20 s total, 2 s per file) stop the work and add a `budget` limitation. The analysis service refuses more than 300 files outright, as a 413 or gRPC `INVALID_ARGUMENT`; both callers cap at 200 first.
- **Limits to know about.**
  - A changed file over 500 kB fails the whole analysis: `fetchFileContents` skips it and the orchestrator then throws `Required source content response is incomplete`. The Action does the same.
  - Tier 1 silently skips a patch over 200 kB (`main.py`): no limitation, log or counter.
  - Tier 2 passes `--max-target-bytes 500000` to the scanner, and nothing reads the scanner's skipped-paths list, so those skips are also silent.
  - `OPENGREP_BATCH_MAX_FILES` and `OPENGREP_BATCH_MAX_BYTES` only size batches; an oversized file gets its own batch and nothing is dropped.
- **Enforced in the App; not implemented in the Action.** In the App, `explainInlineCommentDecision` in `services/api-service/src/services/prAnalysisOrchestrator.js` posts a finding inline only if it is `open`, not a baseline finding and not informational, has confidence of at least 0.70, and is not marked allowlisted, sanitized or validated. The floor then rises by analysis scope: 0.80 for taint (with trace-quality checks), 0.85 for AST pattern, 0.90 for pattern. Unknown scopes are refused, and the line must be reviewable in the diff. Tier 1 findings have no scope, so they face the 0.90 floor and are rarely inline. Upstream, quarantined and unapproved rules never reach the API (see [the posting policy](../services/analysis-service.md#rules-and-the-posting-policy)).

  The Action's `plan_comments` in `action/orchestrator/run.py` checks only informational status, a usable anchored path and line, and the 40-comment cap. It reads no confidence, scope or evidence field, so a finding that is summary-only in the App can be an inline comment in the Action. No parity test covers this gate.

  Two App-side caveats: tier 3 can replace a finding's `confidence` with the model's `adjusted_confidence` with no bound, so a model verdict can lift a low-confidence finding over the floor; and `publishInlineFixes` in `remediationInlineFixes.js` can post an inline comment the gate refused, for a finding with a published verified fix. That path needs the remediation `publish` capability, which is off in production.
- **Enforced.** No informational finding is posted inline. Test-code findings are downgraded to informational, cannot block the check, and appear only as a count in the check summary and review body. The App retires inline comments earlier runs left for them, keeping any that carry a published verified fix.

## 7. CI

- **Enforced.** Secret scanning (`Secret scan (Gitleaks)`) on every pull request and push.
- **Enforced.** The API, github-service, analysis-service, frontend, docker build and remediation integration jobs run on every pull request and feed the aggregate `Required CI` job.
- **Enforced.** `Deploy AWS` deploys only from `main` and only a commit with a successful CI run.
- **Not implemented.** `Required CI` is a job, not a merge gate. There is no branch protection or ruleset on `main`, so nothing blocks a merge with failed checks or a direct push. `.github/workflows/dependabot-automerge.yml` waits for `Required CI` itself before merging Dependabot pull requests.
- **Enforced, as a request only.** `.github/CODEOWNERS` requests a review on every pull request, but without a branch rule it is not required, and it does not fire on the code owner's own pull requests.

## 8. Monitoring

- **Not implemented in production.** There are no alerts and no uptime checks. Container logs go to the CloudWatch log group `/mitig8it/prod`, and nothing reads them automatically. The API serves `/metrics` (secret-gated) and nothing scrapes it.
- **Provisioned, not connected.** Grafana alert rules in `infrastructure/remediation/grafana/alerts/remediation-rules.yaml`.
- **Enforced.** Correlation ids in every log line for cross-service tracing.

See the [observability runbook](../runbooks/observability.md).

## 9. Verification sandbox

The remediation service proves a repair by running a repository's own checks, which is the largest trust boundary in the system. What isolates that execution depends on `SANDBOX_DRIVER`:

- **Development only.** `SANDBOX_DRIVER=local` runs the repository's commands inside the remediation service container with no kernel, network or filesystem isolation. `services/remediation-service/src/sandbox/drivers.py` refuses it when `DEPLOY_ENVIRONMENT`, `ENVIRONMENT` or `NODE_ENV` is `production`. Every result it produces is labelled `development_unverified`. Use it only on repositories you own.
- **Not available.** There is no isolated driver for the AWS deployment. The `kubernetes` driver needs a cluster with a gVisor node pool, and none exists.
- **Enforced by configuration.** Production therefore does not run the remediation service: it is an opt-in compose profile that `deploy.sh` does not start, and the API runs with `REMEDIATION_ENABLED=false`.
- No available driver justifies setting `SANDBOX_NETWORK_POLICY_ATTESTED` or `SANDBOX_NODE_LIMITS_ATTESTED`.
