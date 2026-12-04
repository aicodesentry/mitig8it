# Observability runbook

This runbook describes what mitig8it records in production (logs, metrics, alert definitions), how to find out whether reviews are running and failing, and what to check when they stop. It is for whoever operates the AWS deployment and for contributors who add metrics or log fields.

## What is deployed on AWS

- **Logs: yes.** Every container on the EC2 host writes to the CloudWatch log group `/mitig8it/prod` through the docker `awslogs` driver, one stream per container (`api`, `github`, `analysis`, `caddy`). Retention is 7 days (`log_retention_days` in `infrastructure/aws/terraform/variables.tf`).
- **Metrics: emitted, not collected.** The API serves its metrics on `GET /metrics`, which requires `x-internal-secret` in production. github-service and analysis-service run gRPC only in production and serve no `/metrics`. Nothing on AWS scrapes anything.
- **Traces: none.** The host compose file does not set `OTEL_EXPORTER_OTLP_ENDPOINT`, so the OpenTelemetry instrumentation in the api-service and github-service is inert.
- **Alerts: none.** The Terraform creates no CloudWatch alarm, metric filter or SNS topic.

So nothing pages. Problems show up in the `Deploy AWS` health checks, in the logs, or as a user report.

## Configuration in the repository that is not deployed

| File | State |
|---|---|
| `infrastructure/prometheus/prometheus.yml` | Used by the local compose `prometheus` service. Targets `api-service:3000`, `github-service:3002` and `analysis-service:8001`. Only the API target serves metrics when the other two run gRPC only. |
| `infrastructure/grafana-agent/agent.yaml` | A Grafana Agent scrape and remote-write config. No workflow or compose file uses it. |
| `infrastructure/remediation/grafana/alerts/remediation-rules.yaml` | The three alert rules below, as Grafana rules. Nothing provisions them. |
| `infrastructure/remediation/grafana/dashboards/remediation-overview.json` | A dashboard nothing installs. |

To collect metrics later, a scraper needs network access to the API and the `x-internal-secret` value (or `METRICS_AUTH_TOKEN`, if set) in its `authorization` block. The alert definitions below are PromQL, so they carry over to any Prometheus-compatible backend.

## The metrics

The API registers its product metrics eagerly in `src/utils/metricsRegistry.js`, so every series is present at zero from the first scrape. A counter that appeared only after its first event could not be told apart from a service that stopped reporting.

Analysis:

| Metric | Type | Labels | What it answers |
| --- | --- | --- | --- |
| `mitig8it_analysis_runs_started_total` | counter | `trigger` | Did reviews run at all? |
| `mitig8it_analysis_runs_completed_total` | counter | | How many published a review? |
| `mitig8it_analysis_runs_failed_total` | counter | `reason` | How many failed, and whose fault? |
| `mitig8it_analysis_run_duration_seconds` | histogram | `outcome` | How long does a review take? |
| `mitig8it_analysis_findings_posted_total` | counter | `severity` | What are we telling people? |
| `mitig8it_analysis_queue_depth` | gauge | `status` | How much work is waiting? |
| `mitig8it_analysis_queue_oldest_pending_seconds` | gauge | | How long has the oldest waited? |
| `mitig8it_analysis_seconds_since_last_run_started` | gauge | | When did anything last start? `-1` means never. |
| `mitig8it_analysis_runs_stalled` | gauge | | 1 when work is waiting and nothing is picking it up. |

`reason` is a closed set: `analysis_incomplete`, `github_files_invalid`, `publication_incomplete`, `publication_failed`, `infrastructure`, `unhandled` and `transient_retried`. `transient_retried` is excluded from the failure ratio, because that run has not failed for the pull request author yet.

Remediation (off in production):

| Metric | Type | Labels |
| --- | --- | --- |
| `mitig8it_remediation_jobs_terminal_total` | counter | `state` |
| `mitig8it_remediation_stage_attempts_total` | counter | `stage`, `outcome` |
| `mitig8it_remediation_stage_duration_seconds` | histogram | `stage`, `outcome` |
| `mitig8it_remediation_lease_reclaims_total` | counter | |
| `mitig8it_remediation_action_transitions_total` | counter | `state` |
| `mitig8it_remediation_usage_releases_total` | counter | `reason` |

## The alerts

None of these is deployed. They are kept so the diagnosis steps are ready when a metrics backend exists. Two page and one warns.

### Reviews are failing

`Mitig8itReviewsFailing` fires when, over 15 minutes, at least 3 analysis runs started and more than 30 percent of them ended without publishing a review. With no data it stays inactive: no runs means no ratio, and "nothing ran" is the next alert's job.

Break the failures down by reason:

```promql
sum by (reason) (increase(mitig8it_analysis_runs_failed_total[15m]))
```

- `analysis_incomplete`: an analysis tier returned an unusable response. Ours.
- `github_files_invalid`, `publication_incomplete`, `publication_failed`: GitHub returned something unusable, or the review could not be published. Check GitHub status and the installation token.
- `infrastructure`: network trouble, or a dependency that is slow or down. Check that the `github` and `analysis` containers are healthy.
- `unhandled`: a bug. Find the failing runs and read their logs (see [Correlated logs](#correlated-logs)).

### Reviews are stalled

`Mitig8itReviewsStalled` fires when pending analysis runs are older than 10 minutes and nothing has started for 10 minutes. The API computes that join into the `mitig8it_analysis_runs_stalled` gauge. With no data it fires: an API that is down reports neither backlog nor starts, so the alert also needs an absence condition on `mitig8it_analysis_runs_started_total` for 15 minutes.

When it fires, or when reviews seem to have stopped:

1. Is the API serving? `curl https://api.mitig8it.com/health`. Then open a shell on the host (`aws ssm start-session --target <instance_id> --region us-east-2`) and run `cd /opt/mitig8it && sudo docker compose --env-file host.env --env-file release.env ps`.
2. Did the queue worker start? Look for `Analysis queue worker started` in the `api` log stream since the last container start.
3. Is the database reachable? The queue claim query is the first thing a database outage stops, and it fails quietly in the background rather than in a request.
4. If the gauge is missing rather than 1, the scrape stopped.

### Remediation lease reclaim

`Mitig8itRemediationLeaseReclaim` is a warning. One reclaim is normal recovery after a restart. More than three in 30 minutes means workers are being killed mid-job. See [remediation.md](remediation.md#expired-worker-lease).

## Correlated logs

Every log line from the api, github and analysis services is one JSON object with `severity`, `message`, and whichever of `delivery_id`, `analysis_run_id`, `job_id` and `correlation_id` are known. CloudWatch Logs Insights discovers these JSON fields, so you can filter on them directly.

The identifiers live in an AsyncLocalStorage context in Node and in contextvars in Python. Each service adopts them once per request from the HTTP headers (`x-github-delivery`, `x-analysis-run-id`, `x-job-id`, `x-correlation-id`) or the same keys in gRPC metadata, and passes them on to every downstream call automatically. The queue breaks the request scope, so the delivery id is stored on the `analysis_runs` row and restored when a run is claimed. An automatic retry keeps the delivery id of the run it replaces.

In CloudWatch Logs Insights, select `/mitig8it/prod`. To follow one webhook end to end:

```
fields @timestamp, @logStream, severity, message
| filter delivery_id = "<the delivery id GitHub shows>"
| sort @timestamp asc
```

To follow one review across all three services, filter on `analysis_run_id = "<run id>"` instead. From a terminal:

```sh
aws logs tail /mitig8it/prod --region us-east-2 --log-stream-names api --since 30m --follow
```

## What to measure once metrics are collected

Nothing below has been measured against the deployed service. Record the numbers here when they are.

- **First review latency.** Open a pull request and time from the webhook delivery timestamp GitHub shows to the check run appearing. Compare with `mitig8it_analysis_run_duration_seconds`; the gap is queue wait.
- **Alert thresholds.** After a week of real traffic, check the failure ratio on a normal day. If it sits near 0.3, move the threshold rather than silencing the alert.
