# Observability runbook

How to answer "did reviews run in the last hour and how many failed" without reading
logs, what pages when they stop, and what to do when it does.

For the state of the older local Prometheus and Grafana Agent configurations, see
[operations/observability.md](../operations/observability.md).

## What is deployed on AWS today

- **Logs: yes.** Every container on the EC2 host writes to the CloudWatch log group
  `/mitig8it/prod` through the docker `awslogs` driver, one stream per container
  (`api`, `github`, `analysis`, `caddy`). Retention is 7 days.
- **Metrics: emitted, not collected.** The API still registers the counters below and
  serves them on `GET /metrics`, gated by `x-internal-secret` in production. Nothing on
  AWS scrapes them.
- **Alerts: none.** The Terraform in `infrastructure/aws/terraform/` creates no
  CloudWatch alarms.

So today nothing pages. Problems show up in the deploy workflow's health checks, in
the logs, or as a user report.

## How a metric would get from the service to an alert

1. The API registers its counters on the prom-client default registry. The product
   metrics are loaded eagerly by `src/utils/metricsRegistry.js`, so every series is
   present at zero from the first scrape. A counter that appears only after the first
   event is indistinguishable from a service that stopped reporting.
2. `GET /metrics` on the API's main port serves the registry. In production it
   requires `x-internal-secret`, so a scraper needs that value in its
   `authorization` block.
3. A scraper and an alerting backend have to be added. On AWS that is not built yet.
   The alert definitions in this page are written as PromQL, so they carry over to any
   Prometheus-compatible backend; the Grafana rules in
   `infrastructure/remediation/grafana/alerts/remediation-rules.yaml` hold the same
   expressions.

## The metrics

Analysis, emitted by the API:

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

`reason` is a closed set: `analysis_incomplete`, `github_files_invalid`,
`publication_incomplete`, `publication_failed`, `infrastructure`, `unhandled`, and
`transient_retried`. The last one is counted apart from the rest and excluded from the
failure-ratio alert: that run has not failed for the pull request author yet.

Remediation, also emitted by the API:

| Metric | Type | Labels |
| --- | --- | --- |
| `mitig8it_remediation_jobs_terminal_total` | counter | `state` |
| `mitig8it_remediation_stage_attempts_total` | counter | `stage`, `outcome` |
| `mitig8it_remediation_stage_duration_seconds` | histogram | `stage`, `outcome` |
| `mitig8it_remediation_lease_reclaims_total` | counter | |
| `mitig8it_remediation_action_transitions_total` | counter | `state` |
| `mitig8it_remediation_usage_releases_total` | counter | `reason` |

## The alerts

These are the alert definitions. None of them is deployed on AWS (see above); they are
kept so the diagnosis steps are ready when a metrics backend exists. Two page. One
warns. Everything else that used to be in the rules file queried metrics nothing
emitted, and has been deleted.

### mitig8it_reviews_failing

Fires when, over 15 minutes, at least 3 analysis runs started and more than 30 percent
of them ended without publishing a review.

**No data**: inactive. No runs started means the ratio has no denominator, and "nothing
ran" is the other alert's question.

When it fires, break the failures down by reason:

```promql
sum by (reason) (increase(mitig8it_analysis_runs_failed_total[15m]))
```

- `analysis_incomplete`: one of our analysis tiers returned an unusable response. Ours.
- `github_files_invalid`, `publication_incomplete`, `publication_failed`: GitHub
  returned something unusable, or the review could not be published. Check GitHub
  status and the installation token.
- `infrastructure`: network, or a downstream that is slow or down. Check that the
  `github` and `analysis` containers are healthy (`docker compose ps` on the host).
- `unhandled`: a bug. Find the failing runs and read their lines in CloudWatch Logs
  Insights (see [Correlated logs](#correlated-logs)).

### mitig8it_reviews_stalled

Fires when pending analysis runs are older than 10 minutes and nothing has started for
10 minutes. The service derives that join into the `mitig8it_analysis_runs_stalled`
gauge; the alert reads one series.

**No data**: firing. An API that is down reports neither a backlog nor a start, so
the alert needs a second, absence condition on `mitig8it_analysis_runs_started_total`:
if the series stops arriving for 15 minutes, it fires. Silence is the outage.

When it fires (or when reviews seem to have stopped):

1. Is the API serving? `curl https://api.mitig8it.com/health`, then on the host
   (`aws ssm start-session --target <instance_id> --region us-east-2`):
   `cd /opt/mitig8it && docker compose --env-file host.env --env-file release.env ps`.
2. Did the queue worker start? Look for `Analysis queue worker started` in the `api`
   log stream since the last container start.
3. Is the database reachable? The claim query is the first thing a database outage
   stops, and it fails quietly into the queue rather than into the request path.
4. If the gauge itself is missing rather than 1, the scrape stopped.

### mitig8it_remediation_lease_reclaim

A warning. One reclaim is normal recovery after an instance restart. More than three in
half an hour means workers are being killed mid-job, which usually precedes an outage.
See [remediation.md](remediation.md#expired-worker-lease).

## Correlated logs

Every log line from the API, the github service and the analysis service is one JSON
object with `severity`, `message`, and whichever of `delivery_id`, `analysis_run_id`,
`job_id` and `correlation_id` are known. CloudWatch Logs stores each line as the
message, and Logs Insights discovers the JSON fields, so they can be filtered on
directly.

The identifiers are held in an AsyncLocalStorage context in Node and contextvars in
Python, adopted once per request from HTTP headers (`x-github-delivery`,
`x-analysis-run-id`, `x-job-id`, `x-correlation-id`) or the equivalent gRPC metadata,
and passed on automatically to every downstream call. No call site passes them by hand.

The analysis queue breaks the request scope, so the delivery is stored on the
`analysis_runs` row and the context is re-established when a run is claimed. An
automatic retry inherits the delivery of the run it replaces.

In CloudWatch Logs Insights, select the `/mitig8it/prod` log group. To follow one
webhook end to end:

```
fields @timestamp, @logStream, severity, message
| filter delivery_id = "<the delivery id GitHub shows>"
| sort @timestamp asc
```

To follow one review across all three services, filter on
`analysis_run_id = "<run id>"` instead. Logs are kept for 7 days.

## What to measure once metrics are collected

Nothing below has been measured against the deployed service. Measure it once a
scraper is in place, and record the numbers here.

- **First review latency.** Open a pull request and time from the webhook delivery
  timestamp GitHub shows to the check run appearing. Compare with
  `mitig8it_analysis_run_duration_seconds`: the gap between them is queue wait.
- **Alert thresholds.** After a week of real traffic, check what the failure ratio
  actually is on a normal day. If it sits near 0.3, the threshold is wrong for this
  service and should move, rather than being silenced.
