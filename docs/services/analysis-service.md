# analysis-service

This page describes the analysis-service (`services/analysis-service`), the Python service that scans the changed files of a pull request and returns findings. It is for contributors who add or change detection rules or work on the scan pipeline. It covers what the service does, how the API reaches it, how rules are admitted for posting, its environment variables, and how to run and test it.

## What it does

The api-service sends the changed files of a pull request. The service runs three tiers and returns normalized, clustered findings:

- **Tier 1**: regex rules in `src/security_rules.py`, dependency-risk checks, lockfile checks in `src/dependency_diff.py`, and secret detection in `src/secret_detection.py`. Comments are blanked by `src/comment_stripper.py` before most tier 1 rules run (secret detection reads comments too).
- **Tier 2**: OpenGrep rules in `src/opengrep_rules/*.yml`, run in batches. A parse error or a per-file resource limit in one file keeps the findings from the other files and adds an entry to `analysis_limitations`. An error that is not tied to a file (a bad rule, a config error) fails the tier.
- **Tier 3** (optional): LLM triage of existing findings. It can filter false positives and add an advisory recommendation in `llm_triage.recommendation`. A provider failure returns the findings unchanged. Log lines and error bodies on this path go through `redact()`.

`POST /analyze/pr` (and the `AnalyzePullRequest` RPC) runs tier 1 and tier 2 concurrently and merges them in tier order, so fingerprints and clustering stay stable. Tier 1 has a time budget: `TIER1_BUDGET_SECONDS` (default 20) for the whole pass and `TIER1_FILE_BUDGET_SECONDS` (default 2) per file. Running out keeps the findings already made and adds a `{kind: "budget"}` entry to `analysis_limitations`.

Findings in test code (`tests/`, `__tests__/`, `test_*`, `*.test.*`, `*.spec.*`, see `src/test_code_scope.py`) are still reported, at `info` severity, with `in_test_code` and the scanner's `original_severity` in `evidence_details.extra`.

Patches suggested by the detectors or by tier 3 are not returned: the service clears `remediation_patch` and drops `fixed_code` from every posted finding. Repairs belong to the remediation service.

## How the API reaches it

The api-service calls it over gRPC only, plaintext on the private compose network. The RPCs are `AnalyzePullRequest`, `AnalyzeTier1`, `AnalyzeTier2`, `TriageFindings` and `HealthCheck`, defined in `proto/analysis.proto` (package `mitig8it.analysis.v1`).

Every application RPC needs one `x-internal-secret` metadata value equal to `ANALYSIS_SERVICE_INTERNAL_SECRET`, or `GITHUB_SERVICE_INTERNAL_SECRET` when the first is unset. A wrong or missing value returns `UNAUTHENTICATED`; a server with no secret returns `UNAVAILABLE`. Only `/grpc.health.v1.Health/Check` is open. See the [internal gRPC runbook](../runbooks/internal-grpc-auth.md).

| Where | Address |
|---|---|
| Local compose | `analysis-service:50052` |
| Production | `analysis:8080` |

The gRPC server (`src/analysis_grpc_server.py`, the production image's entry point) listens on `ANALYSIS_GRPC_PORT`, then `PORT`, then `50052`, with `GRPC_WORKERS` threads (default 10; production uses 4).

### The HTTP app

`src/main.py` is also a FastAPI app. Production does not run it. It is used by the remediation service's static-assertion check (`POST /verify/static-assertion`), by the benchmarks, and by `scripts/e2e-happy-path.sh`. Its routes: `GET /`, `GET /health`, `GET /metrics`, `POST /analyze/pr`, `POST /analyze/pr/tier1`, `POST /analyze/pr/tier2`, `POST /analyze/pr/tier3` and `POST /verify/static-assertion`. All except `/` and `/health` require `x-internal-secret`, with the same precedence as gRPC.

## Rules and the posting policy

### Counts

| Source | Rules | Quarantined |
|---|---|---|
| `src/security_rules.py` (tier 1) | 35 | 6 |
| `src/secret_detection.py` | 2 signals | 0 |
| `src/dependency_diff.py` | 3 | 3 |
| `src/opengrep_rules/` language files (C#, Go, Java, JavaScript, PHP, Python, Ruby) | 63 | 2 |
| `javascript_coverage.yml`, `python_coverage.yml` | 106 | 22 |
| `template_coverage.yml` | 9 | 1 |
| `workflow_coverage.yml` (GitHub Actions) | 13 | 6 |

Counted from the source on 2026-12-04. Recount after changing rules.

### Two gates

A finding reaches a reviewer only if its rule passes both gates. `partition_by_posting_policy` in `src/main.py` applies them for every tier. It is the only place a finding is withheld, so the api-service needs no knowledge of the policy.

1. **Posting declaration.** Each rule declares `posting: post` or `posting: quarantine` (on the `SecurityRule` in tier 1, in the YAML `metadata` in tier 2). A quarantined rule still runs. Its matches are counted in `codesentry_analysis_quarantined_findings_total` and returned as the `quarantined_findings` count, but nothing is posted, nothing reaches the check summary, and nothing is handed to remediation.
2. **Publication allowlist.** `src/publication-policy.json` records a SHA-256 digest of each approved rule definition. `src/rule_publication.py` re-hashes every rule at startup; a rule whose definition changed, or that is missing from the file, is withheld. If the file approves no rules, the service refuses to start.

The evidence a new or changed rule needs before it may post, and how to regenerate the allowlist (`python -m benchmarks.rule_quality_gate --refresh-runtime-policy`), are in [benchmarks/rule-quality/README.md](../../benchmarks/rule-quality/README.md). Every rule currently in the allowlist has status `legacy_unvalidated`.

### What a rule must declare

`tests/test_tier2_rule_metadata.py` and `tests/test_rule_posting_policy.py` enforce this:

- `cwe`, a `severity`, a `confidence`, and at least one language.
- `internal_type`, from `taxonomy.CANONICAL_INTERNAL_TYPES`. This is what the product groups and reports on.
- `family`, only when the finding is repairable and the rule's CWE is the one the remediation service derives that family from.
- `posting`, and `posting_evidence` when the rule is quarantined, saying what was measured.
- `precision_evidence` when a precision was measured, naming the corpus or write-up.
- In tier 1, a negative condition goes in `exclusion`, not in a regex lookahead. `find_ineffective_lookaheads()` flags lookaheads that a greedy quantifier can defeat.

Every rule is written in this repository. Public rule libraries are not used because their licences forbid use in a paid service; read [third-party-rules.md](../legal/third-party-rules.md) before importing a rule from anywhere.

Rule ids are normalized by `canonical_check_id`, because OpenGrep names a rule after the path it was loaded from.

### Workflow rules are path-scoped

`workflow_coverage.yml` covers GitHub Actions workflows only. A `.yml` file is scanned only under a `.github/workflows/` path segment (`is_tier2_scannable_path` in `src/test_code_scope.py`), and each rule also has a `paths: include` for `.github/workflows/*.yml` and `*.yaml`. The same scope is written in `prAnalysisOrchestrator.js`, `scripts/replay/prodfilters.py` and `action/orchestrator/pr_scope.py`; `tests/test_supported_extension_parity.py` checks that all four agree.

The pinning repair needs the commit a tagged action resolves to. `src/workflow_action_digest.py` looks it up and adds `evidence_details.extra.resolved_action_digest`, but only when `WORKFLOW_ACTION_DIGEST_LOOKUP` is set. On any failure it adds nothing.

### Secrets in the diff

`src/secret_detection.py` scans added lines only and has two signals, each its own rule id:

- `secret.format.known_key`: seventeen published key formats (AWS, GitHub, Google, Slack, Stripe, Twilio, SendGrid, OpenAI, Anthropic, PEM private keys, JWTs, database URLs, `.env` files), each checked against the structure the format declares. Published example keys and obvious hand-typed fixtures are refused.
- `secret.entropy.credential_assignment`: a high-entropy value assigned to an identifier whose name marks it as a credential, with named exclusions (UUIDs, hashes, paths, placeholders, unsigned JWTs and others).

The entropy signal is off in lockfiles and prose files. Both signals are `info` in test code. There are at most five findings per file per signal, and a `.env` file is one finding. The measurement is in [secrets-in-the-diff-2026-09.md](../validation/secrets-in-the-diff-2026-09.md).

### Precision benchmarks

Each benchmark holds hand-read cases that a rule change must not regress:

| Cases | Test |
|---|---|
| `benchmarks/tier1-precision/cases.json` | `tests/test_tier1_precision_benchmark.py` |
| `benchmarks/tier2-precision/cases.json` | `tests/test_tier2_precision_benchmark.py` |
| `benchmarks/secrets-precision/cases.json` | `tests/test_secrets_precision_benchmark.py` |

To measure a quarantined rule on real code, `scripts/replay/replay.py --snapshot --include-quarantined` keeps its findings and `scripts/replay/score.py` reports them apart from what posts.

## Environment variables

| Variable | Purpose |
|---|---|
| `ANALYSIS_SERVICE_INTERNAL_SECRET` | Internal call secret. Falls back to `GITHUB_SERVICE_INTERNAL_SECRET`. |
| `ANALYSIS_GRPC_PORT`, `PORT`, `GRPC_WORKERS` | gRPC listener, as above. |
| `LLM_PROVIDER` (or `LLM_TRIAGE_PROVIDER`) | Tier 3 provider. Inferred from the keys present when unset. |
| `LLM_MODEL` (or `LLM_TRIAGE_MODEL`) | Model. Defaults: `gemini-2.5-flash-lite` for Gemini, `gpt-4o-mini` for OpenAI. |
| `LLM_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY` | Provider keys. Production sets `GEMINI_API_KEY`. |
| `LLM_BASE_URL` | Base URL for an OpenAI-compatible provider. |
| `LLM_TRIAGE_ENABLED` | Set to a false value to turn tier 3 off. |
| `LLM_TRIAGE_TIMEOUT_SECONDS`, `LLM_TRIAGE_MAX_FINDINGS` | Tier 3 limits. Defaults 45 and 100. |
| `OPENGREP_BATCH_MAX_FILES`, `OPENGREP_BATCH_MAX_BYTES` | Tier 2 batch size. Defaults 25 files and 1 MiB. |
| `TIER1_BUDGET_SECONDS`, `TIER1_FILE_BUDGET_SECONDS` | Tier 1 time budget. Defaults 20 and 2. |
| `WORKFLOW_ACTION_DIGEST_LOOKUP`, `WORKFLOW_ACTION_DIGEST_LOOKUP_TOKEN` | Opt-in action digest lookup and its optional token. |
| `FRONTEND_URL` | Extra CORS origin for the HTTP app. |
| `LOG_LEVEL` | Default `INFO`. |

In production the secrets come from SSM under `/mitig8it/prod/analysis/`. See [AWS deployment](../deployment/aws.md) and [environment.md](../getting-started/environment.md).

## Run locally

From the repository root, `docker compose up` starts it as part of the stack. See [local development](../getting-started/local-dev.md).

To run it on its own, export the root `.env` first, then start either server:

```bash
set -a; source .env; set +a
cd services/analysis-service
pip install -r src/requirements.txt
python src/analysis_grpc_server.py                   # gRPC on 50052
uvicorn main:app --app-dir src --reload --port 8001  # HTTP app
```

## Test

```bash
cd services/analysis-service/src
pip install -r requirements-test.txt
pytest tests -q
```
