# Centralized Security Guardrails

Mitig8it enforces guardrails as a centralized control model, not per-service ad hoc behavior.

Every item below carries its state, because a guardrails document that reads the same whether or
not a control is switched on is the document an auditor trusts and the code contradicts. The
states are:

- **Enforced.** The code refuses without it. Nothing to switch on.
- **Provisioned.** The configuration is in this repository and an operator applies it. Written is
  not applied, and this document cannot tell you which is true of your project.
- **Not implemented.** Named here because its absence is worth knowing, not because it is planned.

As of 2026-10-20. Deployment facts updated 2026-12-04 for the move from GCP to AWS.

## 1) Network and Ingress
- **Enforced.** `api-service` is the only backend service reachable from outside the host.
  Production runs on one EC2 instance whose security group allows only ports 80 and 443,
  and in `infrastructure/aws/host/docker-compose.yml` only the `caddy` container publishes
  ports. Caddy proxies to `api:3000` and to nothing else. The CloudFront distribution in
  front of `www.mitig8it.com` is the other public surface, and it sends `/auth`, `/api` and
  `/health` to that same API through Caddy, so it adds no second origin. There is no SSH;
  shell access is SSM Session Manager.
- **Enforced.** `analysis-service` and `github-service` publish no ports. They listen for
  gRPC on the private compose network (`backend`) and are reachable only from other
  containers on that host. The limit worth knowing: that network is the whole edge. Any
  container on it can open a connection, so the internal secret in section 3 is the only
  check on who calls them.
- **Enforced.** `POST /webhooks/github` is the only webhook route a deployed environment
  exposes. `services/api-service/src/routes/webhooks.js` declares exactly one handler,
  `router.post('/github', ...)`, and `services/api-service/src/app.js` mounts it at
  `/webhooks` behind `express.raw({ type: 'application/json', limit: '10mb' })`.
  `services/github-service/src/routes/webhooks.js` declares a second receiver plus
  `/register` and `/unregister`, but `services/github-service/src/index.js` returns
  immediately after `startGrpcServer()` when `SERVICE_MODE=grpc`, which is what
  the production compose file sets, so that Express app never listens in a deployed
  environment. Its `/register` handler skips its own check when the shared secret is
  unset, which is fail-open; it is development-grade and reachable only on the HTTP
  transport.

## 2) Secret Authority
- **Enforced by the deployment code.** Every application credential is an SSM Parameter
  Store `SecureString` under `/mitig8it/prod/<service>/`. On each deploy
  `infrastructure/aws/host/render-env.sh` writes them to root-only env files on the host
  and fails the deploy if a required name is missing. The API runtime gets only the
  restricted `DATABASE_URL`; the owner credential `DATABASE_MIGRATION_URL` is read by
  `deploy.sh` for migrations and role provisioning and kept out of the API env file.
  GitHub Actions holds no secrets for the deploy: it assumes an AWS role through OIDC.
  The host role can read only its own SSM path, and the instance metadata hop limit of 1
  keeps containers from using that role.
- **Enforced for this repository, and that is all it covers.** The `Secret scan
  (Gitleaks)` job in `.github/workflows/ci.yml` runs on every pull request and push, and
  `.gitignore` excludes every `.env` shape except `.env.example`. Both act on what is
  committed here; neither can say anything about a `.env` on an operator's machine or in a
  deployed environment. `docker-compose.yml` does carry literal secrets in source
  (`devpass123`, `dev-webhook-secret`, `dev-remediation-internal-secret`), all
  development-grade defaults behind `${VAR:-default}` and none of them a production value.
- **Mostly not implemented.** The one rotation tool is
  `bash infrastructure/aws/set-secrets.sh --only <NAME>`, which writes a new value for one
  parameter name (for example `GITHUB_WEBHOOK_SECRET`) to every SSM path that holds it;
  someone runs it by hand, then redeploys. Nothing rotates secrets on a schedule, and nothing measures a
  secret's age or refuses a stale one. `docs/production-readiness.md` and `ROADMAP.md`
  both record rotation as a pending owner action. Two properties make the absence worse
  than a missing cron job: a changed SSM value reaches a service only when the next deploy
  rewrites its env file; and `infrastructure/aws/set-secrets.sh` writes one generated value
  to both `GITHUB_SERVICE_INTERNAL_SECRET` and `ANALYSIS_SERVICE_INTERNAL_SECRET`, which
  between them cover the GitHub boundary, the analysis boundary, the API's `/internal`
  router and both `/metrics` endpoints, so rotating it is a simultaneous change to every
  copy.

## 3) Internal Service Authentication
- **Enforced in both gRPC applications.** The API's `createInternalGrpcMetadata` in
  `services/api-service/src/clients/grpcConnection.js` sends `x-internal-secret` on every
  GitHub and analysis RPC and refuses to call without a configured secret. GitHub uses
  `GITHUB_SERVICE_INTERNAL_SECRET`; analysis prefers `ANALYSIS_SERVICE_INTERNAL_SECRET`
  and falls back to the shared GitHub secret, matching the HTTP path. The GitHub server
  wraps every application handler at registration and the analysis server installs
  `InternalAuthInterceptor` before correlation handling. Both compare credentials in
  constant time, reject missing, wrong, or duplicate credentials with `UNAUTHENTICATED`,
  and reject application calls with `UNAVAILABLE` when their secret is unconfigured.
  The only public probe is the separate `/grpc.health.v1.Health/Check` method; even the
  application `HealthCheck` methods require the secret. Internal calls are always
  plaintext gRPC on the private compose network, so the secret is the only check. Local wire tests cover
  both application boundaries and API metadata. Deployment and live IAM verification
  remain operational steps; see the [internal gRPC runbook](../runbooks/internal-grpc-auth.md).
- **Enforced on the HTTP transport, which is development-grade.** With
  `INTERNAL_SERVICE_TRANSPORT` unset or `http`, the header is sent and
  `ensureInternalAuth` checks it with `crypto.timingSafeEqual`, rejects a mismatch with
  401, and returns 500 when the secret is unconfigured rather than passing the request
  through. `require_internal_auth` in `services/analysis-service/src/main.py` does the
  same with `hmac.compare_digest` and a 503. These HTTP middleware functions are separate
  from the equivalent checks on the deployed gRPC path.
- **Enforced, and missing from this document until now.** Two `x-internal-secret`
  boundaries do run in a deployed environment. Inbound, the API's `/internal` router
  applies its own `ensureInternalAuth` to every route through `router.use(...)` in
  `services/api-service/src/routes/internal.js`, constant-time and failing closed, and it
  has to, because it sits on the one publicly reachable service. Outbound, the repair
  service's `require_internal_auth` in `services/remediation-service/src/main.py` requires
  `REMEDIATION_SERVICE_INTERNAL_SECRET` via `secrets.compare_digest`, failing closed with
  503 when unset. The repair service does not run in production (section 9), so this
  boundary is not live there. Both `/metrics` endpoints
  are gated by the same header, and the API's only in `NODE_ENV=production`.
- **Enforced.** `GITHUB_SERVICE_INTERNAL_SECRET` is the shared secret name, and
  `services/api-service/src/index.js` refuses to start without it when
  `NODE_ENV=production`. It is not one secret for one boundary: the analysis path falls
  back to it when `ANALYSIS_SERVICE_INTERNAL_SECRET` is unset, and both `/metrics`
  handlers fall back to it when `METRICS_AUTH_TOKEN` is unset.

## 4) Input Guardrails
- **Enforced, and it fails closed.** `verifyWebhookSignature` in
  `services/api-service/src/services/githubApp.js` runs before the event is dispatched,
  requires an `sha256=` prefixed `x-hub-signature-256`, compares with
  `crypto.timingSafeEqual`, and throws rather than returning false when
  `GITHUB_WEBHOOK_SECRET` is unset, so an unconfigured service rejects every delivery
  instead of accepting them. It sits at the top of the single `POST /github` handler, so
  it covers every event type with no per-event opt-out.
- **Enforced in the database, not only in code.** The claim transaction in
  `services/api-service/src/routes/webhooks.js` inserts into `webhook_deliveries` with
  `ON CONFLICT (delivery_id) DO UPDATE ... WHERE processing_status IN ('failed',
  'received')` and treats `rowCount === 0` as a duplicate, and
  `services/api-service/migrations/0001_initial_schema.sql` declares `delivery_id
  VARCHAR(255) NOT NULL UNIQUE`. Because the claim and the work share one transaction, a
  failed delivery rolls its claim back and stays retryable.
- **Not implemented as written.** There is no payload constraint for oversized fields and
  none for batch event size. The only bounds on a webhook body are the `10mb`
  `express.raw` limit in `services/api-service/src/app.js` and the `VARCHAR` widths in
  `0001_initial_schema.sql` (`pull_requests.title` is `VARCHAR(1000)`), and the second is
  not a guardrail: an over-width field raises a Postgres error that rolls the delivery
  back rather than being rejected or truncated at the edge. For batch size, the
  `installation_repositories` handler loops over every entry of `repositories_added` and
  `repositories_removed` with no cap and one query per repository, so a large
  installation event is bounded only by the 10 MB body limit. The one explicit byte cap
  found anywhere nearby, `MAX_EVIDENCE_PAYLOAD_BYTES` in
  `services/api-service/src/db/remediation.js`, guards remediation evidence rows and has
  nothing to do with webhook input.
- **Enforced for status and reason; not implemented for UUID and severity.** The status
  allowlist is real: `PATCH /findings/:id/status` in
  `services/api-service/src/routes/findings.js` rejects anything outside `['open',
  'dismissed', 'accepted_risk', 'fixed']` with 400, and a dismissal's reason must survive
  `findingOutcomes.normalizeDismissalReason`, which refuses an unrecognised value and
  returns the allowed list. `POST /suppressions` in
  `services/api-service/src/routes/suppressions.js` requires `repository_id`, `reason`,
  and one of `finding_id` or `fingerprint`, and refuses a `fingerprint` that contradicts
  the named finding. What is not checked: no route validates UUID shape. The only
  `UUID_PATTERN` in the service is in `services/api-service/src/routes/reports.js`;
  `findings.js` and `suppressions.js` pass path and body identifiers straight into
  parameterised SQL, so a malformed id becomes a Postgres cast error and a 500 rather than
  a 400. `severity` is a query filter on `GET /findings` and is passed through to the
  query builder unvalidated. A suppression's `reason` is checked for presence only, not
  against a vocabulary; `normalizeDismissalReason` is applied to it afterwards, for the
  outcome log, and cannot refuse the suppression.

## 5) Authorization and Audit
- **Enforced, but not owner based. The scope is a grant row, and the previous sentence
  named a model this codebase removed.** Every authorization predicate in the API is the
  presence of a `(user_id, repository_id)` row in `repository_access`, not ownership.
  `repositories.owner_id` appears in exactly three places in the service, all of them
  INSERT column lists that write `NULL` (`services/api-service/src/routes/installations.js`
  line 229, `services/api-service/src/routes/webhooks.js` lines 92 and 160), and no SELECT
  or WHERE anywhere reads it. Migration
  `services/api-service/migrations/0010_repository_access_revocation.sql` deletes every
  pre-existing grant and says why: grants derived from installation-wide access are not
  proof of a user's repository permissions. The grants are written by
  `grantRepositoryAccess` in `installations.js` from the intersection of the app's access
  and the user's own GitHub visibility, and revoked by
  `revokeMissingAccessForInstallation` in `services/api-service/src/db/repositories.js`
  plus the triggers in that same migration. The same predicate covers findings,
  suppressions, pull requests, analysis runs, reports, webhook events and remediation, and
  the Postgres row-level security policies in `migrations/0013`, `0014` and `0022` key on
  it too.
- **Not implemented: there is no R in this RBAC.** `repository_access.role` exists and is
  enforced nowhere. `grantRepositoryAccess` writes the literal `'read'` for every user, and
  the only statement in the service that reads the column is an `ORDER BY CASE ra.role`
  in `services/api-service/src/db/remediation.js` that picks a display actor for
  automatic jobs, which is inert because every synced grant is `'read'`. Authorization is
  binary: the grant that permits reading a repository also permits connecting it,
  changing a finding's status, creating and deleting suppressions, and requesting a
  remediation. `services/api-service/src/middleware/auth.js` verifies the JWT and sets
  `req.user`; it makes no authorization decision, and there is no `requireRepoAccess`
  middleware, so the check is inlined in each query and has to be confirmed per query
  rather than centrally.
- **Enforced for suppressions.** Both suppression mutation routes in
  `services/api-service/src/routes/suppressions.js` write `audit_logs`:
  `'suppression.created'` on `POST /suppressions` and `'suppression.deleted'` on
  `DELETE /suppressions/:id`. These are the only two paths in the service that insert or
  delete a suppression row.
- **Not implemented for five of the six finding status paths, so "all" is false.** One
  path audits: `updateStatus` in `services/api-service/src/db/findings.js`, behind
  `PATCH /api/findings/:id/status`, writes `'finding.status.updated'` in the same
  transaction as the UPDATE. Five do not, and three of them touch `findings.status` on
  every analysis run:
  - `dismiss` (`db/findings.js`), called from `applySuppressions` in
    `prAnalysisOrchestrator.js`, moves a finding `open` to `dismissed` on a suppression
    match with no audit row and no outcome row.
  - `markFixed` (`db/findings.js`), called from `persistAndFilter`, bulk-updates every
    finding the fresh analysis no longer reports to `fixed` in one statement. It records
    `finding_outcomes` and no `audit_logs`.
  - `upsert` (`db/findings.js`) re-opens on re-detection with
    `status = CASE WHEN status = 'fixed' OR suppression_applied THEN 'open' ELSE status END`,
    with neither an audit row nor an outcome row.
  - `handleReviewComment` in `services/api-service/src/services/findingThreadEvents.js`
    dismisses a finding when a reviewer replies on the thread. This is a person
    dismissing a finding, the same intent the `PATCH` route audits, and it writes
    `finding_outcomes` only. Whether a dismissal is audited depends on which channel it
    arrived through.
  - `restoreExpiredSuppressions` (`db/findings.js`) moves findings back to `open` when a
    suppression expires or is deleted, unaudited, and it is called from the three read
    helpers `listByPullRequest`, `listAll` and `getById`, so a plain `GET /api/findings`
    changes finding statuses across every repository the caller can reach and records
    nothing.

  Nothing structurally prevents this. There is no shared audit helper in `src/db/`: the
  one `audit()` function is private to `db/remediation.js`, and `db/findings.js` and
  `routes/suppressions.js` each hand-write their own INSERT. An adjacent gap is already in
  `docs/architecture/known-debt.md`, which records that inline fix publication and
  feedback are not written to `audit_logs`.

## 6) Analysis Guardrails
- **Enforced, with two silent limits and one that fails the run closed.** The changed-file
  cap is real and honest in both products: `FILE_CAP = 200` in
  `services/github-service/src/services/githubInternalOperations.js` and
  `MAX_CHANGED_FILES = 200` in `action/orchestrator/pr_scope.py` both review the first 200
  files in path order and report a `file_cap` limitation rather than refusing the pull
  request, and `action/tests/test_node_parity.py` pins the two to each other. The tier 1
  time budgets in `services/analysis-service/src/main.py`
  (`TIER1_BUDGET_SECONDS`, 20 s; `TIER1_FILE_BUDGET_SECONDS`, 2 s) stop the work and
  append a `budget` limitation. `analyze_pull_request_payload` in the same file refuses a
  payload of more than 300 files outright, as a 413 or a gRPC `INVALID_ARGUMENT`, though
  both callers cap at 200 first, so it is defence in depth and not the operative limit.
  Three things the sentence hides:
  - A file over 500 kB does not degrade the review, it fails it. `fetchFileContents`
    skips the file (`Buffer.byteLength(content) > 500000`) and the orchestrator then
    throws `Required source content response is incomplete`
    (`prAnalysisOrchestrator.js`); `action/orchestrator/run.py` raises the equivalent
    `ActionError` and says why in a comment. That is the safe direction, and it means one
    large generated file that the vendor filters miss aborts the whole analysis.
  - The 200 kB per-patch cap in tier 1 (`if len(patch) > 200_000: continue` in `main.py`)
    drops the file with no limitation, no log and no counter, inside the same loop that
    records a limitation for both of its time budgets. The run reports coverage it did not
    earn.
  - Tier 2 passes `--max-target-bytes 500000` to the scanner in
    `services/analysis-service/src/opengrep_runner.py`, and nothing reads the scanner's
    `paths.skipped`, so those skips are equally invisible.

  `OPENGREP_BATCH_MAX_FILES` (25) and `OPENGREP_BATCH_MAX_BYTES` (1 MiB) in
  `opengrep_runner.py` are not limits and should not be read as any: `build_scan_batches`
  says in its own docstring that an over-budget file still gets its own batch, because
  dropping it would hide code. Nothing is excluded and every batch's findings are merged.
- **Enforced and much stronger than written for the App. Not implemented in the Action,
  so as an unqualified claim it is false.** In the App the gate is
  `explainInlineCommentDecision` in
  `services/api-service/src/services/prAnalysisOrchestrator.js`, and it is not one
  threshold. It requires status `open`, refuses a baseline finding, refuses an
  informational test-code finding, applies a 0.70 floor on the finding's numeric
  `confidence`, vetoes anything whose `sanitizer_status` is allowlisted, sanitized or
  validated, then raises the floor by analysis scope: 0.80 for taint (and additionally
  refuses a weak trace quality, weak evidence strength or a trace with no steps), 0.85
  for ast-pattern (and refuses low or weak evidence), 0.90 for pattern. An unrecognised
  scope is refused by default, and `buildSurfaceDecisions` additionally requires the
  finding's file and line to be reviewable in the diff. Upstream,
  `partition_by_posting_policy` in `main.py` removes every finding from a quarantined rule
  before the response is built, so a rule whose measured precision is below the threshold
  reaches nothing at all. Because tier 1 findings carry no `analysis_scope`, they default
  to `pattern` and face the 0.90 floor, so most tier 1 rules are never inline in the App.

  The Action enforces none of this. `plan_comments` in `action/orchestrator/run.py`
  filters on informational, a usable path and line, diff anchoring and the 40-comment cap,
  and reads no confidence, scope, sanitizer or evidence field; `confidence` appears
  nowhere in `action/` outside one test fixture. Every non-quarantined finding at any
  confidence is posted inline if it lands on a changed line, so a rule that is
  summary-only in the App is an inline comment in the Action on the same diff.
  `action/tests/test_node_parity.py` pins many behaviours between the two products but
  nothing about this gate, so the divergence is untested in either direction.

  Two App-side caveats: `services/analysis-service/src/llm_triage.py` lets tier 3 replace
  a finding's `confidence` with the model's `adjusted_confidence` with no bound relative
  to the rule's shipped value, so a low-confidence rule can be lifted over the floor by a
  model verdict; and `publishInlineFixes` in
  `services/api-service/src/services/remediationInlineFixes.js` can create the inline
  comment the gate refused, for a finding with a published verified fix. That path is
  gated on the remediation policy's `publish` capability, and the shipped default policy
  is `remediation-v1-disabled`, so it is latent rather than live.
- **Enforced.** No informational finding is posted inline. A finding in test code is
  downgraded to the
  informational severity upstream, cannot block the check, and carries no fix the author is
  asked to apply, so both the App and the Action report it as a count in the check run summary
  and the review body ("N informational findings in test code, not posted") and annotate
  nothing. The App retires the inline comments earlier runs left for one, by fingerprint, on
  every analysis; a comment carrying a published verified fix is kept.

## 7) CI Guardrails
- **Enforced.** Secret scanning on every pull request and push, as the `Secret scan (Gitleaks)`
  job in `.github/workflows/ci.yml`.
- **Enforced.** API, GitHub service, analysis, frontend, docker build and remediation integration
  jobs all run on every pull request, and all of them feed the aggregate `Required CI` job.
- **Not implemented.** `Required CI` is a job name, not a merge gate. There is no branch
  protection rule and no ruleset on `main`, so nothing refuses a merge whose checks failed and
  nothing refuses a direct push. `.github/workflows/dependabot-automerge.yml` polls for
  `Required CI` itself before merging, which is one workflow doing the work a branch rule should
  do, for one kind of pull request.
- **Enforced.** `.github/CODEOWNERS` requests a review on every pull request. A request is not a
  requirement: making it one needs the branch rule above. GitHub does not request a review from
  the author, so this does not fire on pull requests opened by the code owner.

## 8) Monitoring Guardrails
- **Not implemented in production.** There are no alerts. Container logs go to the
  CloudWatch log group `/mitig8it/prod`, one stream per container, and nothing reads them
  automatically. The services expose `/metrics` (secret-gated) and nothing scrapes it.
- **Provisioned, not connected.** Grafana rules in
  `infrastructure/remediation/grafana/alerts/remediation-rules.yaml`. No metrics source in
  production feeds them.
- **Enforced.** Correlation IDs in logs for cross-service tracing.
- **Not implemented.** Uptime checks against the API and analysis health endpoints.

## 9) Verification Sandbox

The largest trust boundary in the system, and the one this document previously did not mention.
The remediation service proves a repair by running a repository's own checks. What isolates that
execution depends on `SANDBOX_DRIVER`:

- **Development-only fallback.** `SANDBOX_DRIVER=local` runs the repository's
  own commands inside the remediation service container: no kernel, network or filesystem
  isolation, and no broker trust boundary. `services/remediation-service/src/sandbox/drivers.py`
  refuses it when `DEPLOY_ENVIRONMENT`, `ENVIRONMENT` or `NODE_ENV` is `production`. Every
  result it produces is labelled `development_unverified`, which is the honest label and
  not a mitigation. Use it only for repositories the operator owns and has enrolled as test
  repositories.
- **Not available.** There is no isolated driver for the AWS deployment. The
  `cloud_run_job` driver, which ran each check in a separate Cloud Run job and labelled
  evidence `isolated_job`, depended on the GCP project that has been deleted and is being
  removed. The Kubernetes driver needs a GKE cluster with a gVisor node pool that was never
  applied.
- **Enforced by configuration.** Because of the two points above, production does not run
  the remediation service. It is an opt-in compose profile that `deploy.sh` does not start,
  and the API runs with `REMEDIATION_ENABLED=false`.
- No driver available today justifies `SANDBOX_NETWORK_POLICY_ATTESTED` or
  `SANDBOX_NODE_LIMITS_ATTESTED`.
