# mitig8it

[![CI](https://github.com/aicodesentry/mitig8it/actions/workflows/ci.yml/badge.svg)](https://github.com/aicodesentry/mitig8it/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

mitig8it reviews pull requests for exploitable code. It posts each finding as an inline comment
and, where it can, a fix underneath as a suggestion you commit with one click. A fix is posted only
after mitig8it has shown it works: it generates a regression test for that finding, requires the
test to fail on the original code, applies the fix, and requires the test to pass. Nothing merges
automatically, and mitig8it has no code path that commits to your branch.

Built and maintained by [Neha Chaudhari](https://github.com/nebullii).

![A mitig8it review comment on a diff: a high-severity SQL injection finding, a suggested change that parameterises the query, and a line saying the regression test failed on the original code and passed with the change](docs/assets/review-suggestion.png)

## Two ways to run it

**GitHub Action.** Runs in your own runner with your workflow's token and stores nothing. Add this
file as `.github/workflows/mitig8it.yml`:

```yaml
name: Security review
on: pull_request
permissions:
  contents: read
  pull-requests: write
  checks: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # `v1` is the released major; it only ever moves forward within 1.x.
      # A digest pin is stronger, because a tag can be moved and a digest cannot:
      #   gh api repos/aicodesentry/mitig8it/commits/v1 --jq .sha
      # then use that sha as the ref, keeping `# v1` in a trailing comment.
      - uses: aicodesentry/mitig8it/action@v1
```

The `v1` tag has not been released yet, so this snippet does not resolve today. See
[docs/releasing.md](docs/releasing.md). Inputs, permissions and what changes when you add a model
key are in [action/README.md](action/README.md).

**GitHub App.** The hosted App at [www.mitig8it.com](https://www.mitig8it.com) runs the same
detection on our infrastructure and adds a dashboard, per-repository history, suppressions and
baselines. Fix generation is not enabled on the hosted App yet.

Both read the same optional [`.mitig8it.yml`](docs/getting-started/configuration.md) file.

## How it works

1. A pull request arrives. The changed files are fetched, filtered by `.mitig8it.yml`, and capped
   at 200 files.
2. Tier 1 runs regex rules over the diff. Tier 2 runs AST rules (OpenGrep) over each file. All
   rules are written in this repository. Tier 3, optional, asks a model to triage the findings.
3. A rule posts only if it passes the publication policy. A rule that fails it is quarantined: it
   still runs and is counted, but nothing it finds reaches you.
4. Findings are deduplicated, clustered and fingerprinted, so the same issue is not reported twice.
5. For a finding in a supported repair family, the engine writes a patch and proves it. Seven
   families on JavaScript and Python are proven by a test that fails before the fix and passes
   after it. Workflow fixes are checked by static assertion: the rule no longer matches, nothing
   else in the file changed, and nothing ran. When the engine cannot prove a fix, it says why
   instead of guessing.
6. mitig8it posts an inline comment per finding, a suggestion block per proven fix, and one check
   run. A re-run edits its earlier comments instead of adding new ones.

Why fixes must be proven, and what the proof does and does not establish:
[docs/design/prove-before-post.md](docs/design/prove-before-post.md). Architecture:
[docs/architecture/overview.md](docs/architecture/overview.md).

## Measurements

Measured in September 2026. Each cell links to the run that produced it.

| What | Measured | Read it as |
| --- | --- | --- |
| Precision of findings that post | [0.67 to 0.97](docs/validation/vulnerable-corpus-2026-09.md#precision-before-and-after) | 172 findings adjudicated by hand across 23 vulnerable repositories. 0.67 for everything the scanner produced, 0.97 for what posted once the five worst tier 1 rules were quarantined. |
| Recall on labelled vulnerabilities | [0.40 to 0.58](docs/validation/vulnerable-corpus-2026-09.md#recall) | Of 171 labelled vulnerabilities, 100 produced a finding on the labelled line. Recall is the weaker half. |
| Findings on clean code | [134 over 165 pull requests](docs/validation/real-repo-replay-2026-09.md) | Merged pull requests from 11 public libraries with no known vulnerability. 30 of the 134 findings were read by hand and 29 were wrong, which led to quarantining five tier 1 rules. |
| The Action on real repositories | [63 of 65 comments](docs/validation/action-trial-2026-09.md) | Installed on private copies of ten real repositories: 63 true positives, 1 false positive, 1 unsure. |
| Evaluation corpus | [63 fixtures](benchmarks/remediation/README.md) | 51 repairs verified and 12 correct abstentions under both adapters. |
| Verified fixes on real vulnerable code | [17](docs/validation/static-assertion-2026-09.md) | Out of 249 findings in a supported family. 8 verified by running a test, 9 by static assertion only. |

A 100% pass rate on the evaluation corpus is not a quality claim. How to read each number is in
[docs/validation/README.md](docs/validation/README.md).

## Limitations

- **Few verified fixes on real code.** Most findings in a supported family get no proof, mainly
  because the sandbox has no copy of the packages the code imports.
- **Recall is uneven.** Some classes, such as deserialization, are close to fully detected; others,
  such as path traversal, are near half. A clean review does not mean the code is clean.
- **Repair verification is development-grade.** Tests run as ordinary subprocesses with no network,
  kernel or filesystem isolation, and every fix comment says "development sandbox".
- **Repair covers fewer languages than detection.** Detection reads JavaScript, TypeScript, Python,
  Java, Go, Ruby, PHP, C#, templates and GitHub Actions workflows. Repair covers JavaScript, Python
  and workflows. A finding without a repair still posts, with the reason no fix is offered.
- **Some findings are not shown on the pull request.** Informational findings are not posted, and
  GitHub rejects inline comments on lines the pull request did not touch. Those findings appear
  only in the check summary.

Open work: [ROADMAP.md](ROADMAP.md). Engineering debt left on purpose:
[docs/architecture/known-debt.md](docs/architecture/known-debt.md).

## Reproduce the numbers

```sh
make deps && make bench
```

This needs Python 3.11 and Node 22 or later, and no database, credentials or model key. It runs
the rule quality gate, the tier 1 and tier 2 precision gates and the evaluation corpus, and prints
one table. Compare it with the reference output in
[docs/validation/README.md](docs/validation/README.md). `make test` runs every test suite. The
corpus and replay measurements download third-party repositories, and each document names its own
command.

## Repository layout

| Path | Contents |
| --- | --- |
| `action/` | The GitHub Action. |
| `services/api-service/` | Control plane: sign-in, webhooks, REST API, migrations. |
| `services/github-service/` | GitHub App adapter: files, comments, check runs. |
| `services/analysis-service/` | Detection rules and the analysis engine. |
| `services/remediation-service/` | Repair: templates, proof generation, sandbox. |
| `frontend/` | The dashboard. |
| `proto/` | gRPC definitions for internal calls. |
| `infrastructure/` | AWS Terraform and host files, local monitoring config. |
| `benchmarks/` | Precision gates and the remediation evaluation corpus. |
| `scripts/` | Setup, verification and replay scripts. |
| `docs/` | All other documentation. Start at [docs/README.md](docs/README.md). |

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers running the tests and benchmarks and what a new rule,
fixture or repair family needs. Starting points are in
[docs/contributing/good-first-issues.md](docs/contributing/good-first-issues.md). A false positive
is the most useful thing you can report, and there is an issue form for it.
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) applies.

## Security

Report a vulnerability in mitig8it to support@mitig8it.com, not to the issue tracker.
[SECURITY.md](SECURITY.md) says what is in scope.

## License

[Apache-2.0](LICENSE).
