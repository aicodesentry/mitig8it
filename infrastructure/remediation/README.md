# Remediation infrastructure definitions

This directory holds the deployment definitions for running the remediation service with an isolated Kubernetes sandbox, plus the alert rules, dashboard, and local telemetry config. It is for operators and contributors who would deploy that shape or change it. None of it has been applied: production on AWS runs without remediation (see [docs/runbooks/remediation.md](../../docs/runbooks/remediation.md)), and no cluster exists for these manifests.

## Contents

| Path | What it is |
| --- | --- |
| `kubernetes/` | A Kustomize base: namespace, gVisor RuntimeClass, resource quotas, service accounts and RBAC, network policies, the repair service, worker, sandbox broker, and OTel collector workloads, and their Services. Required fields are `__TOKEN__` placeholders. |
| `render_kubernetes.py` | Fills the placeholders and validates the values. |
| `grafana/alerts/remediation-rules.yaml` | Alert rules. One remediation rule, `Mitig8itRemediationLeaseReclaim` (warning, more than three lease reclaims in 30 minutes), plus two review rules described in the observability runbook. |
| `grafana/dashboards/remediation-overview.json` | A remediation dashboard. |
| `otel/collector-dev.yaml` | The collector config used by the local `docker-compose.yml`. It prints redacted telemetry to stdout and keeps nothing. |

Nothing here creates a cluster, key, TLS certificate, secret, image, bucket, or database.

## Render and validate

The base has required `__TOKEN__` fields, so render it first. The renderer rejects mutable image tags, broad CIDRs, unknown tokens, and output paths inside the source tree.

```sh
python infrastructure/remediation/render_kubernetes.py \
  --output /secure-render/remediation \
  --remediation-service-image 'REGISTRY/remediation@sha256:...' \
  --remediation-worker-image 'REGISTRY/remediation@sha256:...' \
  --sandbox-broker-image 'REGISTRY/remediation@sha256:...' \
  --otel-collector-image 'REGISTRY/collector@sha256:...' \
  --remediation-api-gcp-service-account 'SERVICE_ACCOUNT_EMAIL' \
  --remediation-worker-gcp-service-account 'SERVICE_ACCOUNT_EMAIL' \
  --kubernetes-api-cidr 'CONTROL_PLANE_PRIVATE_CIDR' \
  --remediation-external-egress-cidr 'APPROVED_EGRESS_GATEWAY_CIDR' \
  --remediation-database-cidr 'POSTGRES_PRIVATE_CIDR'
kubectl kustomize /secure-render/remediation >/secure-render/remediation.yaml
kubectl apply --server-side --dry-run=server -f /secure-render/remediation.yaml
```

The two `--remediation-*-gcp-service-account` flags fill `iam.gke.io/gcp-service-account` annotations on the API and worker service accounts. They are still required by the renderer and by the CI render check in `.github/workflows/remediation.yml`, and they have no effect on a cluster that is not GKE.

The egress CIDR must identify a reviewed egress gateway or proxy, never `0.0.0.0/0`. That gateway is responsible for the separately reviewed model provider, artifact storage, and telemetry destinations. This repository performs no deploy; only a change-managed deploy may replace the dry run.

## Prerequisites for a real deployment

- A Kubernetes cluster with NetworkPolicy enforcement and a `gvisor` RuntimeClass backed by the `runsc` handler. Runner pods carry the label `app=mitig8it-sandbox`, and the namespace default-deny policy blocks their network and metadata access.
- Immutable images for the repair service, worker, broker, collector, and runner (`services/remediation-service/Dockerfile`, `Dockerfile.broker`, `Dockerfile.runner`). The runner digest must also be in `SANDBOX_ALLOWED_IMAGE_DIGESTS`.
- Kubernetes Secrets supplied from a secret manager, never committed here:
  - `remediation-service-secrets`: the internal API secret, provider settings, broker URL, token and attestation fields, `REMEDIATION_DATABASE_URL`, `REMEDIATION_ARTIFACT_BUCKET`, and `REMEDIATION_ARTIFACT_KMS_KEY`.
  - `sandbox-broker-secrets`: broker token, attestation secret, key ID, broker ID, and the runner image allowlist.
  - `sandbox-broker-tls`: `tls.crt` and `tls.key`, with a SAN for the cluster DNS name used by `SANDBOX_BROKER_URL`.
  - `remediation-observability-secrets`: upstream OTLP endpoint and auth.
- The broker Service terminates TLS itself on 8443 and is exposed as HTTPS on ClusterIP port 443. Set `SANDBOX_BROKER_URL` to its HTTPS DNS name, and add the CA to the repair image if it is private.
- A private Kubernetes API CIDR. The rendered exception is only for the broker; runner pods have no token and no RBAC.
- An artifact store for the `postgres` execution backend. Its client in `services/remediation-service/src/executions.py` is a Google Cloud Storage client with a KMS key name, and nothing provisions a bucket. A deployment on any other provider needs that client replaced first.

The broker sends each check its input as a one-use Kubernetes Secret capped at 700 KB, which is separate from the artifact store. A larger verification returns `unsupported`; never work around it with bucket credentials, a mount, or runner egress.

## Safety gates and limits

- `SANDBOX_NETWORK_POLICY_ATTESTED` and `SANDBOX_NODE_LIMITS_ATTESTED` are `false` in these manifests and in every compose file, and the Kubernetes driver answers `inconclusive` (`sandbox_isolation_not_attested`) until both are `true`. Set them only after a deployed test shows each check runs in its own gVisor pod, egress and metadata stay denied, logs are bounded, and node process, ephemeral-storage, and log-rotation limits hold.
- The broker Role is limited to Jobs, Pods and Pod logs, and one-use Secrets in the sandbox namespace. It has no ConfigMap, PVC, exec, cluster-wide, or runner authority.
- The OTel collector keeps error traces and 10% of other traces, with memory limits and batching. An attribute processor strips source, prompts, completions, and patches.
- The dashboard queries some series the API does not emit (`budget_stops_total`, `evaluation_suite_pass_ratio`, `github_stale_head_rejections_total`, `reconciliation_age_seconds`, `spend_reserved_usd_total`, `spend_settled_usd_total`, all prefixed `mitig8it_remediation_`); those panels show no data. The API emits `stage_attempts_total`, `stage_duration_seconds`, `lease_reclaims_total`, `action_transitions_total`, `usage_releases_total`, and `jobs_terminal_total`.
- Nothing scrapes metrics in production, so no rule here can fire. See [docs/runbooks/observability.md](../../docs/runbooks/observability.md).
- The fixtures in `benchmarks/remediation/fixtures/` are CI smoke coverage, not release evidence. The normal workflow expects the release evaluator to exit 2. A manual `release_gate=true` run requires exit 0, which needs the reviewed 120-case corpus and signatures; it still deploys nothing and enables nothing.
