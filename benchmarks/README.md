# Benchmarks

This directory holds every benchmark, precision gate and evaluation corpus for mitig8it, plus a
small dataset for comparing candidate language models. This page is the index: one paragraph per
subdirectory, then the model-comparison dataset in full. It is for contributors who change rules,
repairs or models and need to know which check covers their change. Dated results from these
benchmarks are written up in [docs/validation](../docs/validation/README.md).

`make bench` runs the rule quality gate, the tier 1 and tier 2 precision gates and the remediation
corpus under its two offline adapters, then prints one summary table
([scripts/bench-summary.py](../scripts/bench-summary.py)).

## Subdirectories

**[analysis_recommendations/](analysis_recommendations/README.md)**: a smoke evaluation of the
tier 3 model recommendation path. Six synthetic, labelled pull request diffs with findings already
attached are sent to the analysis service's triage endpoint. It tests the model's verdict and
recommendation, not a detector.

**authz-handlers/**: 30 hand-labelled route handlers from four repositories, and a runner
(`run.py`) that asks a model whether a handler is missing an ownership or role check. Scope and
status are in [docs/validation/authz-handlers-2026-10.md](../docs/validation/authz-handlers-2026-10.md).
This directory has no README.

**dataset/** and **eval.py**: the model-comparison dataset described [below](#model-comparison-dataset).

**[remediation/](remediation/README.md)**: the offline seed harness for repository-level repairs:
81 authored fixtures (supported repairs, negatives that must be refused, and adversarial
repositories), the release manifest and the evaluator. [DEVELOPMENT.md](remediation/DEVELOPMENT.md)
covers the local `make dev-eval` loop and optional LangSmith uploads.

**results/**: output directory for benchmark runs. Generated `*.json` and `*.txt` reports are
gitignored. One dated record is checked in:
[e2e-successes-2026-10-13.md](results/e2e-successes-2026-10-13.md).

**[rule-quality/](rule-quality/README.md)**: the rule publication criterion. A new or changed rule
may post only with at least 100 reviewed holdout predictions, no unresolved judgments, and a
two-sided 95% Wilson lower precision bound of at least 0.95. `make bench-rule-quality` runs the
same check that CI, the release workflow and the `Deploy AWS` workflow enforce. Existing rules are
reported as legacy exceptions, not as validated detections.

**[secrets-precision/](secrets-precision/README.md)**: one fixture per key format and entropy shape
the secrets detector claims, plus every line the September 2026 measurement judged wrong.

**[security_curation/](security_curation/README.md)**: validation and optional LangSmith
publishing for two synthetic, source-backed datasets used against the triage path: application
security cases and AI-reviewer (prompt-injection) cases. Both the v1 and v2 catalogs are kept, each
with its source list.

**[tier1-precision/](tier1-precision/README.md)**: labelled lines with a known verdict, and the
regression gate a tier 1 rule change must pass.

**[tier2-precision/](tier2-precision/README.md)**: one fixture per tier 2 rule, plus every line a
rule was narrowed away from, so a rule cannot silently start or stop matching.

**[vulnerable-corpus/](vulnerable-corpus/README.md)**: labelled vulnerable lines in pinned
third-party repositories, used to measure recall. Not part of `make bench`, because it downloads
the repositories.

The Python modules at the top level (`rule_quality_gate.py`, `quality_gate.py`,
`production_readiness.py`, `detection_evaluation.py`) implement the gates described in
[rule-quality/README.md](rule-quality/README.md). Their tests sit beside them as `test_*.py`.

## Model-comparison dataset

`dataset/` and `eval.py` compare candidate language models on security classification of short
code snippets, before a model is considered for the analysis pipeline. This is a small synthetic
set. It is not evidence of detector or production accuracy.

```
benchmarks/
├── dataset/
│   ├── true_positives/    # code with known vulnerabilities
│   │   ├── python.json
│   │   ├── javascript.json
│   │   ├── java.json
│   │   └── go.json
│   └── true_negatives/    # safe code that looks suspicious
│       ├── python.json
│       ├── javascript.json
│       ├── java.json
│       └── go.json
└── eval.py
```

### Contents

- 24 true positives: code with a confirmed vulnerability, labelled with CWE and severity.
- 18 true negatives: safe code that a naive scanner might flag (parameterized queries, safe
  loaders and similar).
- Languages: Python, JavaScript/TypeScript, Java, Go.
- Each entry names the rule it exercises in `rule_source`.

### Running

```bash
# Install the SDK for the provider you are evaluating.
pip install anthropic openai

# Anthropic model
export ANTHROPIC_API_KEY=sk-...
python benchmarks/eval.py --provider anthropic --model <pinned-model-id> \
  --input-price <usd-per-million> --output-price <usd-per-million>

# OpenAI model
export OPENAI_API_KEY=sk-...
python benchmarks/eval.py --provider openai --model <pinned-model-id> \
  --reasoning-effort medium \
  --input-price <usd-per-million> --output-price <usd-per-million>

# Read a key from an existing gitignored env file without sourcing it as shell code
python benchmarks/eval.py --provider openai --model <pinned-model-id> \
  --env-file benchmarks/remediation/.env --api-key-env REPAIR_LLM_API_KEY \
  --input-price <usd-per-million> --output-price <usd-per-million>

# Quick test on a few samples
python benchmarks/eval.py --provider openai --model <pinned-model-id> --samples 5 \
  --max-requests 5 --input-price <usd-per-million> --output-price <usd-per-million>
```

Other flags: `--timeout` and `--output`. Run `python benchmarks/eval.py --help` for details.

### Metrics

- Precision: of the snippets flagged, how many are vulnerable.
- Recall: of the vulnerable snippets, how many were flagged.
- F1: harmonic mean of precision and recall.
- Latency: p50 and p95 response time per snippet.
- Cost: total and per-scan API cost, from the prices you pass.

Provider and parse failures stay in the denominator and make the command exit nonzero. Prices are
required inputs, not built-in constants. Reports record dataset and prompt digests, Wilson
intervals, the valid-response rate and limitations. Run every candidate on the same pinned inputs.
Promote a model only if it meets the product's quality, latency and cost thresholds on
independently reviewed holdout traffic.

### Adding samples

Add an entry to the relevant file under `dataset/true_positives/` or `dataset/true_negatives/`:

```json
{
  "id": "tp-py-009",
  "rule_source": "which rule this tests",
  "language": "python",
  "cwe": "CWE-XXX",
  "owasp": "A03:2021",
  "severity": "high",
  "expected_verdict": "vulnerable",
  "description": "what the vulnerability is",
  "code": "the code snippet"
}
```

True negatives also need a `why_safe` field explaining why the code is safe despite looking
suspicious.
