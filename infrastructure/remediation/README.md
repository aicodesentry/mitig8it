# Remediation infrastructure staging definitions

Nothing in this directory has been applied. It holds plain Kubernetes manifests
(`kubernetes/`), the renderer that fills their required tokens
(`render_kubernetes.py`), Grafana alert rules and dashboards (`grafana/`), and the
local OpenTelemetry collector config (`otel/`). It creates no cluster, key, TLS
certificate, secret, image, bucket or control-plane endpoint.

The Google Cloud Terraform that used to live in `terraform/` (Cloud Tasks queue,
Scheduler job, the CMEK artifact bucket, Workload Identity bindings, and the
Cloud Run Jobs sandbox) was deleted when production moved to AWS and the GCP
project was deleted. Nothing replaces it yet.

The repair service persists durable request/result artifacts through
`REMEDIATION_DATABASE_URL`, `REMEDIATION_ARTIFACT_BUCKET`, and
`REMEDIATION_ARTIFACT_KMS_KEY`; the worker runs `python -m src.worker` in its
own Deployment. The artifact store in `src/executions.py` is still a Google
Cloud Storage client, so the default `postgres` execution backend has no
provisioned bucket after the Terraform removal. This is distinct from sandbox
input transfer: the broker still limits its one-use Kubernetes Secret payload to
700 KB. A larger sandbox verification remains `unsupported`; never substitute
bucket credentials, a mount, or runner egress for that capability.

## Render and validate a deployment

The checked-in Kustomize base deliberately has required `__TOKEN__` fields.
Render it first; the renderer rejects mutable images, broad CIDRs, unknown
tokens, and output paths inside the source tree. The two
`--remediation-*-gcp-service-account` flags fill GKE Workload Identity
annotations (`iam.gke.io/gcp-service-account`) on the API and worker service
accounts. They are still required by the renderer and by the CI render check,
and they have no effect on a cluster that is not GKE.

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

Only a change-managed deploy operation may replace the final dry-run; this
repository intentionally performs no deploy. The egress CIDR must identify a
reviewed egress gateway/proxy, not `0.0.0.0/0`. That gateway is responsible for
the separately reviewed provider, artifact storage, and telemetry upstream
destinations.

## Production prerequisites

- An existing Kubernetes cluster with NetworkPolicy enforcement and a `gvisor`
  RuntimeClass backed by the `runsc` handler. Validate the runner has label `app=mitig8it-sandbox`; the
  namespace default-deny policy then blocks its network and metadata access.
- Immutable repair-service, worker, broker, collector, and runner images. The
  runner digest must also be in `SANDBOX_ALLOWED_IMAGE_DIGESTS`.
- Secret-manager supplied Kubernetes Secrets, never committed here:
  - `remediation-service-secrets`: internal API secret; provider settings;
    broker URL/token/attestation fields; `REMEDIATION_DATABASE_URL`,
    `REMEDIATION_ARTIFACT_BUCKET`, and `REMEDIATION_ARTIFACT_KMS_KEY`.
  - `sandbox-broker-secrets`: broker token, attestation secret/key ID/broker ID,
    and the runner image allowlist.
  - `sandbox-broker-tls`: `tls.crt` and `tls.key`, with a certificate SAN for
    the cluster DNS used by `SANDBOX_BROKER_URL`.
  - `remediation-observability-secrets`: upstream OTLP endpoint and auth.
- The broker Service terminates TLS itself on 8443 and is exposed as HTTPS on
  ClusterIP port 443. Set `SANDBOX_BROKER_URL` to its HTTPS DNS name; provide a
  CA trust chain in the repair image where a private CA is used.
- A cluster-specific private Kubernetes API CIDR. The rendered exception is
  only for the trusted broker; runner pods have neither token nor RBAC.
- The approved database and egress-gateway CIDRs used by the renderer.
- An artifact bucket and KMS key for `REMEDIATION_ARTIFACT_BUCKET` and
  `REMEDIATION_ARTIFACT_KMS_KEY`. Nothing in this repository provisions them
  now, and the service's artifact client is still Google Cloud Storage.

## Safety gates and current limits

- `SANDBOX_NETWORK_POLICY_ATTESTED` and `SANDBOX_NODE_LIMITS_ATTESTED` remain
  hard-coded `false`. Change either only after staging evidence proves each
  check runs in its own gVisor Job, egress/metadata stay denied, bounded logs
  are captured, and node/container process, ephemeral-storage, and log-rotation
  controls work.
- The broker Role is deliberately limited to Jobs, Pods/Pod logs, and one-use
  Secrets. It has no ConfigMap, PVC, exec, cluster-wide, or runner authority.
- OTel collector tail sampling retains error traces and 10% of other traces;
  memory limits and batching bound it. Source, prompts, completions, and patches
  are stripped. The API metrics dashboard uses the four currently declared
  remediation series; lease reclaim remains uninstrumented until its counter is
  incremented.
- The six seed fixtures are CI smoke coverage, not release evidence. The normal
  workflow expects the release evaluator’s diagnostic exit 2. A manual
  `release_gate=true` run requires exit 0, which needs the reviewed 120-case
  corpus and signatures; it still does not deploy or enable remediation.
