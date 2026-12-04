# Remediation operations runbook

This runbook is for operators of the remediation (automatic fix) feature: its state in production, what must be true before it is turned on, and what to do when a job, the sandbox, the model provider, the database, or GitHub misbehaves. How the service works, its reason codes, and every setting are in [services/remediation-service/README.md](../../services/remediation-service/README.md).

## Current state

Remediation does not run in production. On the AWS host the API runs with `REMEDIATION_ENABLED=false`, `REMEDIATION_WORKER_INPROCESS=false`, and `REMEDIATION_WORKER_ENABLED=false`. The `remediation` container in `infrastructure/aws/host/docker-compose.yml` is in the opt-in `remediation` compose profile, which `deploy.sh` does not start. That profile sets `SANDBOX_DRIVER=local` with `DEPLOY_ENVIRONMENT=production`, and the service refuses the local driver in production, so it cannot start on the host. There is no isolated sandbox on AWS.

Publishing is closed independently of the flags: the API's `publish` and `auto_generate` capabilities require `services/api-service/src/quality-release.json` to declare `remediation_release_verified: true`, and it declares `false` (see [remediation-release-evidence.md](remediation-release-evidence.md)). Do not hand-edit it.

The feature runs only in the local development stack, where every result is `development_unverified`.

## Before enabling remediation outside local development

A configuration that claims `independent_sandbox` verification needs all of the following, with recorded evidence from a non-production deployment, before `REMEDIATION_ENABLED` is set or either `SANDBOX_NETWORK_POLICY_ATTESTED` or `SANDBOX_NODE_LIMITS_ATTESTED` is set to `true`:

1. A Kubernetes cluster with NetworkPolicy enforcement and a gVisor RuntimeClass, and the manifests in `infrastructure/remediation/` rendered with immutable images and narrow private CIDRs (see [infrastructure/remediation/README.md](../../infrastructure/remediation/README.md)). The runner image digest is in the broker's `SANDBOX_ALLOWED_IMAGE_DIGESTS`.
2. An artifact store for the `postgres` execution backend. Its client is still Google Cloud Storage, so on AWS that client has to be replaced first.
3. The broker's `sandbox-broker` ServiceAccount can create, list, and delete only its one-use Jobs and input Secrets; a runner pod has no service-account token, no RBAC, and no network or metadata egress.
4. `SANDBOX_BROKER_URL` reaches the broker over TLS: `sandbox-broker-tls` holds `tls.crt` and `tls.key`, the SAN matches the Service DNS name, and the repair image trusts the issuing CA.
5. The repair service's model provider egress goes through a reviewed egress gateway. The base manifests deny it.
6. An exploit check and a behavior check have passed through the deployed gVisor runner with signed broker evidence. A local Docker result does not count.
7. `quality-release.json` was produced by the release evidence process, not edited by hand.

The broker sends sandbox input as a one-use Kubernetes Secret capped at 700 KB. A larger payload must return `unsupported`; do not work around it by mounting storage, passing cloud credentials, or enabling runner egress.

## Configuration on the AWS host

`render-env.sh` writes each service's env file from SSM Parameter Store. For remediation:

- `/mitig8it/prod/remediation/REMEDIATION_SERVICE_INTERNAL_SECRET` (required for the profile), and optionally `REPAIR_LLM_BASE_URL`, `REPAIR_LLM_API_KEY`, and `REPAIR_LLM_MODEL` under the same prefix.
- `/mitig8it/prod/api/REMEDIATION_SERVICE_INTERNAL_SECRET`, the same value, held by the API. Provider values are never placed on the API.

`infrastructure/aws/set-secrets.sh` creates both internal-secret parameters together. To rotate it, run `bash infrastructure/aws/set-secrets.sh --only REMEDIATION_SERVICE_INTERNAL_SECRET`, then redeploy.

The remediation flags themselves are set in the `environment` block of the host compose file, not in SSM.

## Diagnosing a job

`GET /api/remediations/:id/evidence` is the first thing to read. It is authorized like the preview and read-only, and unlike the preview it answers in any job state, including a job that repaired nothing. Nothing it returns can be applied.

It carries `job_id`, `job_state`, `stage`, `head_sha`, `base_sha`, `attempts`, `reason`, a `records[]` index of `{attempt, kind, recorded_at}`, and the persisted payloads by kind:

| Kind | What to look for |
| --- | --- |
| `groups` | Per group: finding IDs, state, reason, and `reason_evidence`, which records whether each proof came from the service or the model, whether each template was `proven`, `not_proven`, `rejected:<code>`, or `not_attempted:<reason>`, and whether each candidate came from `template`, `model`, or `retry`. This answers "why did nothing ship". |
| `verification` | Baseline and candidate check results, the verification level, and the evidence digest. |
| `agent_trace` | The step sequence with argument digests only. A template pass is one `template_patch` step. |
| `usage` | Input and output tokens and provider request IDs. A group the templates proved records zeros. |
| `budget_reservation` | Reserved against settled spend. Check this after a provider outage. |
| `candidates` | Per-candidate evidence, including `candidate_source`. |

Payloads above 256 KB are dropped at persistence time rather than truncated, so a missing record of a kind that should exist means the payload was oversized, not that the stage did not run. Skip reason codes are listed in the service README under "When the service abstains".

`GET /api/pull-requests/:id/remediations` returns the capability report, which says per capability why it is off (`global_kill_switch_off`, `feature_flag_off`, `dependency_not_configured`, `release_evidence_missing`) and lists `rule_families_excluded_by_policy`. After any release that adds a repair family, check that list: an explicit `REMEDIATION_ALLOWED_RULE_FAMILIES_JSON` written before the family existed leaves it off, and the only other symptom is a `No automatic fix: ... disabled by policy` line on pull requests. The API also logs the list once at startup.

## Automatic generation and inline publication

When the `auto_generate` capability is on, the API queues one remediation job for the open, blocking findings of a pull request head right after that head's analysis is published. Rows carry `origin = 'automatic'` and a null `created_by`; one automatic job is allowed per head, and the queue step never fails or delays the analysis.

When the job is ready, the `remediation.ready` outbox event publishes the verified fixes under the app's own inline finding comments, wrapped in `<!-- mitig8it-fix:<candidate id> -->` markers so a redelivery or regeneration updates in place. Each section is a GitHub suggestion block, one line saying what was verified, and a collapsed details block. Other regions of the same candidate (an added import, a change above the sink) get their own inline comment when the diff shows them. A finding the service skipped gets one `No automatic fix: <reason>` line.

1. To stop automatic generation only, set `REMEDIATION_PUBLISH_ENABLED=false`; manual generation from the panel keeps working. To stop both, set `REMEDIATION_GENERATE_ENABLED=false`.
2. A `remediation.ready` event that fails on GitHub backs off and dead-letters after `REMEDIATION_OUTBOX_MAX_ATTEMPTS` (default 5). A refusal (`publish_disabled`, `job_not_ready`, or a moved head) is recorded as delivered with nothing written. `remediation_jobs.inline_fixes_head_sha` records the head the sections were written for.
3. GitHub writes happen only after the pull request head is read, and nothing is written if it moved. Only comments authored by the app are edited. Applying a suggestion is a normal human push that supersedes the job and starts a fresh analysis.
4. A re-analysis of the same head re-renders the finding comments without queuing a new job, so the API republishes the existing ready jobs' fix sections afterwards. Publication is keyed by candidate marker; a duplicated fix section means the marker changed, not that it ran twice.

## Residual report

A developer applies a fix with GitHub's **Commit suggestion** button. GitHub co-authors the commit to the app, the push webhook recognizes that trailer and records an `observed_apply` action, and the commit is analysed afresh. When that analysis finishes, the API publishes one report comment per observed apply (updated in place on retry). The same text is the verification check summary: who applied the fix and in which commit, the applied fixes, the remaining open findings by file and severity, the findings not repaired automatically with the reason for each, and the line "Merging stays a human action on GitHub."

Informational findings in test code are listed separately and do not count toward the blocking total. The check is green only when no blocking finding remains in the pull request's changed files.

If the report is missing, check that the action reached `completed`; `publishResidualComment` refuses with `action_not_completed` in every earlier state. The reconciler also sweeps for pending residual comments, so a transient GitHub failure resolves without intervention. If the report's remaining count disagrees with the inline finding comments on the same head, trust the inline comments and the database, and record the discrepancy.

## Ambiguous GitHub write

1. Leave the action in `reconciling`. Do not retry a comment or check-run publication by hand or by replaying the outbox event. No operation writes repository code; the App has no contents write permission.
2. Preserve the action ID, manifest digest, expected head and base, and the adapter operation ID. Read the comment or check run back by its marker or external ID.
3. Record only `applied`, `not_applied`, or `unresolved`. `unresolved` blocks the action; it is not permission to regenerate a patch.
4. If any action appears to have bypassed the exact-head or manifest checks, set `REMEDIATION_ENABLED=false`. Preserve audit and GitHub response evidence before changing flags.

## Sandbox or verification failure

1. Treat broker transport errors, an invalid MAC, a timeout, missing dependencies, a network-policy failure, or an incomplete check as `inconclusive`, never passed.
2. Keep both attestation gates `false`, and disable generation while investigating, if a runner reaches DNS, metadata, the Kubernetes API, private networks, or the internet, or if process, ephemeral-storage, or log limits cannot be demonstrated.
3. Check that the runner uses `runtimeClassName: gvisor`, the `sandbox-no-access` service account, no token mount, a bounded `emptyDir`, and an allowlisted digest. Find broker Jobs and Secrets by their labels (`app=mitig8it-sandbox`, `execution=<digest-prefix>`) and delete only the exact orphans, after evidence is kept.
4. Do not add a broad egress rule or a Docker socket or host mount to make a fixture pass. Missing dependencies stay unsupported until a reviewed, pinned runner image contains them.

## Expired worker lease

1. Stop duplicate workers first. An expired worker must not publish results or write to GitHub.
2. Inspect the job's state version and fencing token, outbox status, and attempt record. Resume only through the control plane's compare-and-swap claim path.
3. Reconcile any in-flight external action before reclaiming it. A delivery or HTTP timeout does not prove the external operation failed.
4. The reconciler's lease sweep increments `mitig8it_remediation_lease_reclaims_total`. Cross-check it against the job's fencing token history in the audit log. One reclaim is normal recovery.

## Metrics and alerts

Nothing collects metrics in production. The API defines and exposes the remediation counters on its secret-gated `/metrics` route, but nothing scrapes them, so no alert can fire. [observability.md](observability.md) describes what exists.

`infrastructure/remediation/grafana/alerts/remediation-rules.yaml` holds one remediation rule, `Mitig8itRemediationLeaseReclaim` (warning, more than three reclaims in 30 minutes). Once metrics are collected, `mitig8it_remediation_jobs_terminal_total{state=...}` answers "how many repairs failed today". The job and action tables and the audit log stay the authority for anything a counter cannot settle. There is no queue-age or reconciliation-age metric; measure both from the job and action tables.

For telemetry problems, check the collector's upstream endpoint and redaction processor. Missing telemetry must not stop a job, but an audit persistence failure blocks every write. Never put source, prompts, patches, tokens, or tool output into metric labels or logs.

## Provider outage

1. Confirm the failure is upstream: generation attempts fail or time out while snapshotting and retrieval succeed, and the repair service logs provider transport or HTTP status errors rather than schema or policy rejections.
2. Leave `REMEDIATION_PUBLISH_ENABLED` alone. An outage does not invalidate candidates already verified.
3. Set `REMEDIATION_GENERATE_ENABLED=false` if the error rate stays high. Queued jobs then end as `unsupported` or `inconclusive` instead of spending the budget on retries.
4. Check reserved against settled spend in `budget_reservation`. Every provider call reserves a worst case first, so an outage that loses responses leaves reservations the reconciler must release, and they reduce the next job's budget until it does.
5. A provider error is never a verification result. Confirm no job moved to `ready` during the outage, and that interrupted runs resumed from their last checkpoint rather than restarting with a fresh budget.
6. Restore generation only after the provider recovers and the reservation drift is back to zero.

## Database saturation

1. Identify the exhausted resource before restarting anything: connection slots, transaction age, lock waits, or disk.
2. Reduce demand: set `REMEDIATION_GENERATE_ENABLED=false` and run fewer workers. Do not raise pool sizes to clear a backlog; that moves the failure into the database.
3. Do not restart workers to clear stuck jobs. Let an expiring lease expire or be released through the compare-and-swap path, or two workers may publish results for one job.
4. If audit writes fail, publication must stay blocked even after the rest of the database recovers.
5. After recovery, confirm the outbox drains, no action is stuck in `reconciling`, and no lease is held by a worker that no longer exists.

## Queue backlog

1. Separate a backlog from a stall. In a backlog, jobs progress slowly and queue age rises; in a stall, no stage transitions happen at all, which points to workers, leases, or the database.
2. Check provider rate limits, GitHub installation limits, database capacity, and sandbox capacity.
3. Add workers before changing per-installation limits; lowering fairness only moves the delay to other tenants.
4. Cancel superseded work. A job whose pull request head has moved cannot produce a usable candidate.

## Revoked installation

1. Treat a revoked or suspended GitHub App installation as an immediate write stop for that installation. Queued publications must fail closed, not retry.
2. Flags and permissions are checked immediately before each GitHub write. A candidate generated while the installation was authorized carries no authority once it is revoked.
3. Before marking a publication failed, read the comment or check run back by its marker or external ID; a revoked token does not prove it did not land.
4. Delete or expire snapshots and artifacts for that installation under the retention policy. Do not keep repository content after access is withdrawn.
5. Re-enabling needs a fresh installation authorization. Do not reuse a stored token or resume a job generated under the old one; regenerate from the current head.

## Model or prompt regression

1. Confirm it is the model or prompt, not the fixtures or a policy change: compare verified repair precision, abstention, and regression rate against the previous release on the same suite and manifest.
2. Pin the last known good versions: set `REPAIR_LLM_MODEL` to the previously evaluated model and pin the prompt, tool schema, and policy versions. The request's `versions.repair_model` must match `REPAIR_LLM_MODEL`, so a mismatch fails closed.
3. Where the regression is limited to one family, narrow `REMEDIATION_ALLOWED_RULE_FAMILIES_JSON` instead of turning the feature off. Leave verified candidates alone.
4. Do not lower an evaluation gate to restore throughput.
5. Add the case as a fixture where data policy allows, and require a full release suite run before promoting a new version.
6. Fixes a developer already applied are not reverted automatically. Prepare a reviewed revert if an applied commit is implicated.

## Reconciliation after a database restore

1. Keep every write flag off during the restore. A restored snapshot is older than the GitHub history it describes.
2. Bring the database up with workers stopped, so no outbox row whose effect already landed is replayed.
3. List every action that was not terminal in the snapshot, plus every action created after the snapshot time that the audit trail or GitHub shows. For each, compare the expected head, manifest digest, and adapter operation ID against GitHub.
4. Record each as `applied`, `not_applied`, or `unresolved`. `unresolved` blocks the action and is not permission to regenerate.
5. Only when every action has an outcome: restart workers, then re-enable generation, then publication, in that order.
6. Before the first worker starts, confirm fencing tokens and leases are consistent. A restored fencing token lower than one GitHub already saw lets a stale writer act.

## Single-instance development mode

This mode runs one instance per service, with no separate worker and no separate broker, against repositories the operator owns. It produces `development_unverified` results only and is not release evidence. It cannot run on the AWS host (the local driver is refused under `DEPLOY_ENVIRONMENT=production`), and publication stays closed while `quality-release.json` is unverified, so fixes are visible in the panel but are not posted to GitHub.

API service:

```text
REMEDIATION_ENABLED=true
REMEDIATION_GENERATE_ENABLED=true
REMEDIATION_PUBLISH_ENABLED=true
REMEDIATION_ALLOW_DEVELOPMENT_VERIFICATION=true # required: the only executed level this stack produces
REMEDIATION_DISPATCH_MODE=inprocess
REMEDIATION_WORKER_INPROCESS=true               # control-plane loop inside the API process
REMEDIATION_SERVICE_URL=http://remediation:8002
REMEDIATION_SERVICE_INTERNAL_SECRET=...
REMEDIATION_SANDBOX_IMAGE_DIGEST=...            # required by policy; unused by the local driver
REMEDIATION_INPUT_USD_PER_MILLION_TOKENS=...
REMEDIATION_OUTPUT_USD_PER_MILLION_TOKENS=...
REMEDIATION_ALLOWED_RULE_FAMILIES_JSON=[...]    # optional; default is every family
REMEDIATION_WORKER_POLL_MS=5000                 # optional, minimum 1000
REMEDIATION_RECONCILE_INTERVAL_MS=60000         # optional, minimum 1000
```

`REMEDIATION_WORKER_INPROCESS` is the API's own switch and does not read `REMEDIATION_WORKER_ENABLED`, which guards only the standalone `node src/workers/index.js` process. The in-process loop stops on SIGTERM with the API.

Repair service:

```text
REMEDIATION_SERVICE_INTERNAL_SECRET=...         # the same value the API sends
REMEDIATION_EXECUTION_BACKEND=local
REMEDIATION_LOCAL_STATE_DIR=/var/lib/remediation
REMEDIATION_WORKER_INPROCESS=true               # durable worker loop inside the service process
SANDBOX_BROKER_MODE=inprocess                   # no separate broker service
SANDBOX_DRIVER=local
SANDBOX_NETWORK_POLICY_ATTESTED=false           # must stay false
SANDBOX_NODE_LIMITS_ATTESTED=false              # must stay false
REPAIR_LLM_BASE_URL=...
REPAIR_LLM_API_KEY=...
REPAIR_LLM_MODEL=...                            # must equal the request's versions.repair_model
```

The `SANDBOX_BROKER_*` connection settings are not read while `SANDBOX_BROKER_MODE=inprocess`. The repair image carries a pinned Node 22 runtime because the local driver runs checks (`node --check`, the generated tests) as subprocesses in the service container. The API sends the internal secret as both `x-internal-secret` and an `Authorization` bearer, and the service accepts either.

Limits of this mode:

- Every executed result is `development_unverified`: a pipeline integrity signal, not repair quality.
- No isolation. Checks run as ordinary subprocesses in the repair container, with no gVisor, no NetworkPolicy, no read-only root, and no resource limit beyond a wall-clock timeout.
- One instance. The execution store is a SQLite file under `REMEDIATION_LOCAL_STATE_DIR` and is lost with that storage.
- Owned repositories only. The generated tests load repository code inside the service container.

## Local development stack

The root `docker-compose.yml` runs `remediation-service` on 8002, `remediation-worker` (`python -m src.worker`), `sandbox-broker` on 8003, `api-worker` (`node src/workers/index.js`), and `otel-collector` with `infrastructure/remediation/otel/collector-dev.yaml`.

```sh
docker compose build remediation-service remediation-worker sandbox-broker
docker compose up api-service api-worker remediation-service remediation-worker sandbox-broker otel-collector
```

The compose defaults set `REMEDIATION_GENERATE_ENABLED=true` and leave `REMEDIATION_ENABLED` and `REMEDIATION_PUBLISH_ENABLED` false, so every capability is off until a developer opts in through `.env`. The `REPAIR_LLM_*` provider settings pass through from the host environment and are unset by default.

This stack is not evidence of anything beyond pipeline integrity:

- The `local` backend and `local` driver mean no Kubernetes Job, no gVisor, no NetworkPolicy, and no node limits. Every executed result is `development_unverified`.
- Both attestation gates are `false` and must stay `false`. Nothing this stack reports justifies setting either.
- The broker speaks plain HTTP, so the stack does not exercise the TLS transport a real deployment needs.
- There is no artifact bucket and no upstream telemetry backend. The collector prints redacted telemetry to stdout.
- The repair image creates `/var/lib/remediation` owned by uid 65532, so a fresh `remediation_data` volume inherits that ownership. A host bind mount must be writable by uid 65532.
