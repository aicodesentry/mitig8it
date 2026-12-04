# Production readiness

This is the working checklist for taking mitig8it from a system that works on friendly
repositories to one that behaves correctly on repositories it has never seen, and that tells its
operators when it does not. It is for maintainers and contributors deciding what to work on next.
Each item states the bar, the current state, and the evidence. An item moves to "done" only with a
merged pull request or a recorded live check. [ROADMAP.md](../ROADMAP.md) is the short public list
of the items that are not done.

States: done, in progress, open. Of the 31 items below, 4 are done, 15 are in progress and 12 are
open.

## The quality gate

The machine-enforced quality decision is `python -m benchmarks.production_readiness`, or
`make production-readiness`. It writes JSON and exits 2 when production quality evidence is
missing. The strict result on 2026-12-04 is **not ready**:

- 194 posting rules are frozen legacy exceptions with no qualifying holdout evidence, 35 rules are
  quarantined, and no rule is statistically validated.
- Remediation has no configured cryptographic verifier for external review signatures and no
  independently reviewed release corpus.

Until that changes, `.github/workflows/deploy-aws.yml` runs the gate in compatibility mode: the
rule-quality gate must pass, but legacy rules without independent evidence may ship. The strict
result is printed on every deploy and every CI run. Switch the deploy back to strict once rules
carry evidence.

Passing unit tests or `make bench-rule-quality` does not change that decision. `make quality-report`
only writes the report and is not a shipping gate. The criterion itself is in
[benchmarks/rule-quality/README.md](../benchmarks/rule-quality/README.md). This gate covers
analysis and remediation quality only; the trust, operations and distribution items below are
separate work.

## Live rollout blockers

Production runs on AWS: one EC2 host running docker compose, described in
[deployment/aws.md](deployment/aws.md).

- `Deploy AWS` (`.github/workflows/deploy-aws.yml`) runs the quality gate above in compatibility
  mode before it builds any image, and prints the strict result. Do not weaken the rule-quality
  gate to make a deployment pass.
- `Deploy AWS` requires a green CI run for the exact commit, but no GitHub Environment approval.
  The deploy role trusts only workflows on `main` (`infrastructure/aws/terraform/iam_github.tf`),
  and a job that declares an Environment gets a different OIDC subject and is refused, so adding an
  approval needs a change to the role's trust policy.
- There is no isolated sandbox for remediation on AWS, so the remediation service does not run in
  production (`REMEDIATION_ENABLED=false`).

## 1. Correctness on unfamiliar input

| Item | Bar | State | Evidence |
| --- | --- | --- | --- |
| Tolerant scanning | A parse warning or per-file timeout records a limitation and keeps every other result. Only configuration errors fail closed, with details in the log. | in progress | PR 437: warnings and per-file timeouts become limitations (`opengrep_runner.py`); reproduced on nebullii/test-only#135, where one lexical error had discarded 97 results. Not yet certified that only configuration errors fail closed. |
| File caps degrade, not fail | A pull request over the 200-file cap is reviewed up to the cap with a limitation line, not failed. | done | PR 442. `FILE_CAP` in `services/github-service/src/services/githubInternalOperations.js` reviews the first 200 files in path order and returns a `file_cap` limitation; tested in `analysisLifecycle.test.js`. |
| One finding per vulnerable line | Findings from both analysis tiers cluster; one suggestion per line. | done | PR 429. The control plane calls the two tier endpoints separately, so the fold happens at the one point that sees both; pinned by `services/analysis-service/src/tests/test_cross_tier_duplicates.py`. |
| Unsupported families are skipped, not fatal | A finding outside the supported families never blocks fixes for the others. | done | The residual report lists skipped findings. |
| Real-repository validation | Analysis and remediation replayed over recent pull requests of at least ten public repositories (JavaScript and Python, monorepos, vendored and generated code, non-UTF-8 content), with every crash, timeout and limitation triaged. | in progress | PR 440: 165 merged pull requests from 11 repositories, four bugs on unfamiliar input fixed. PR 447 and PR 449: 171 labelled vulnerabilities in 23 repositories, precision of posted findings 0.97. The recall ratchet baseline (2026-10-22) hits 105 of 171 labels (0.61), 90 of them from rules allowed to post (0.53). Detail in [validation/vulnerable-corpus-2026-09.md](validation/vulnerable-corpus-2026-09.md). |
| Rule publication policy | New, changed and re-enabled rules need at least 100 reviewed holdout predictions, no unresolved judgments, and a 95% Wilson lower precision bound of at least 0.95. | in progress | Gate and runtime admission are implemented. 194 frozen legacy exceptions remain unvalidated and 35 rules are quarantined (quality gate, 2026-12-04). |
| Tier 2 coverage | Rules for the OWASP classes across JavaScript, TypeScript, Python and template languages, written in-house because the public rule libraries forbid use in a paid service. | in progress | 191 in-house rules across 11 files in `services/analysis-service/src/opengrep_rules/`, including workflow and template rules. Workflow tampering and secrets in the diff are covered: [validation/workflow-tampering-2026-09.md](validation/workflow-tampering-2026-09.md), [validation/secrets-in-the-diff-2026-09.md](validation/secrets-in-the-diff-2026-09.md). |
| Obfuscated and dynamic code | Rules that flag obfuscated or dynamically assembled code added by a pull request. | open | No rule for this category exists. |
| Dependency additions | A newly added dependency is judged for install scripts, non-registry sources and names close to popular packages, with the open question left to tier 3. | in progress | `services/analysis-service/src/dependency_diff.py` reads added lockfile entries offline and emits three signals, all quarantined and unmeasured. The tier 3 judgment is not built. |
| One rule format | XXE reaches full coverage, and the surviving tier 1 regex rules are ported to the tier 2 YAML engine, so there is one rule format and one dedup path. | open | Four XXE rules exist (Python, Java, PHP). Tier 1 is still regex in `services/analysis-service/src/security_rules.py`. |
| Evaluation corpus | The release manifest's minimum: 120 externally reviewed cases, 20 supported cases per family, 30 negatives and 30 adversarial cases, run on every change. | in progress | `benchmarks/remediation/`: 81 authored fixtures (67 supported, 10 negatives, 4 adversarial), all passing under both adapters with an empty known-failures list. No family reaches 20 and there are no external review signatures. |

## 2. Trust

| Item | Bar | State | Evidence |
| --- | --- | --- | --- |
| Isolated verification | Every published fix is verified in a fresh, network-denied container, with the level stated in the comment. | open | The sandbox drivers are the local subprocess driver (development only) and a Kubernetes Job driver that no deployed cluster runs. Remediation is off in production. |
| No write access to code | The GitHub App requests no `contents: write`. Fixes are applied through GitHub's suggestion button under the developer's identity. | in progress | PR 442: apply-commit path and merge controller removed; no `createCommitOnBranch`, `git/refs`, contents PUT or merge call remains. The owner still has to set the App's Contents permission to read-only. |
| Uninstall deletes data | `installation.deleted` purges findings, runs, jobs and evidence for that installation within 24 hours. | in progress | PR 442: purge across 25 tables 24 hours after `installation.deleted` (`services/api-service/src/services/installationPurge.js`), integration-tested against Postgres under row-level security. Not signed off. |
| Outcome record | Every published fix, apply, dismissal, suppression, thread resolution, re-analysis result and residual is recorded append-only with a reason. | in progress | PR 436. Partly shipped. |
| Three product numbers | Apply rate, dismiss rate and residual rate per installation and per rule, on the dashboard and as metrics. | in progress | PR 436: hourly roll-up, `GET /api/reports/quality`, three gauges, dashboard tiles. The per-rule breakdown is not certified. |
| Security page states facts only | Every claim on mitig8it.com/security is sourced from code or docs. | done | PR 428. |
| Secrets handling | Model key rotated; secret paths excluded from model context; keys stripped from logs. | in progress | Rotating the model key is an owner action (status unverified). To rotate one secret: `bash infrastructure/aws/set-secrets.sh --only NAME`, then redeploy. |

## 3. Operations

| Item | Bar | State | Evidence |
| --- | --- | --- | --- |
| First review latency | Under 20 seconds after a pull request opens during working hours. | open | The API runs continuously on one EC2 host, so there is no cold start. The number has not been measured. |
| Metrics reach a dashboard | Request, queue, analysis and remediation metrics visible in a dashboard. | open | Ten product metrics are exposed on `/metrics`. Nothing scrapes them in production. See [runbooks/observability.md](runbooks/observability.md). |
| One alert that matters | Page when reviews fail or stall for 15 minutes. | open | The "reviews failing" and "reviews stalled" rules are written. No alert is deployed. |
| Structured logs with correlation | Every log line carries the delivery id or analysis run id across the three services. | in progress | PR 444: delivery, run and job ids over headers, gRPC metadata and the queue in all three services. Logs go to CloudWatch log group `/mitig8it/prod`. Not signed off. |
| Staging environment | The same workflow deploys a staging copy of the services from a branch before main. | open | There is no staging environment. |
| Database backup and restore drill | A point-in-time restore exercised once and documented. | open | Postgres is on Neon. No restore has been exercised. |
| Runbooks exercised | Each runbook under `docs/runbooks/` run end to end once by someone other than its author. | open | |
| Row-level security enforced | The runtime database role has no `BYPASSRLS`. | in progress | `infrastructure/aws/host/deploy.sh` provisions and verifies a separate `NOBYPASSRLS` runtime role before it starts the API, and the API refuses elevated roles at startup. Real-login integration tests cover all 12 forced-RLS tables. There is no recorded check that the live deployment runs on that role. See [runbooks/runtime-database-role.md](runbooks/runtime-database-role.md). |

## 4. Distribution

| Item | Bar | State | Evidence |
| --- | --- | --- | --- |
| Public dogfood | The App reviews every pull request on aicodesentry/mitig8it. | in progress | `.github/workflows/mitig8it-self-review.yml` runs the Action on pull requests from branches in this repository. The App does not yet review every pull request. |
| Public sandbox | Anyone can open a pull request against a public repository and watch the review land without installing anything. | open | |
| GitHub Action | `uses: aicodesentry/mitig8it/action@v1` with the workflow's own token and no App install. | in progress | The Action is in `action/` and the release workflow exists ([releasing.md](releasing.md)). No `v*` tag has been pushed, so there is no release, no published image and no measured cold start. Defects from the ten-repository trial are open: [validation/action-trial-2026-09.md](validation/action-trial-2026-09.md). |
| Marketplace listing | Listed with the verified creator badge. | open | Blocked on an owner decision: the Marketplace lists only an `action.yml` at the repository root, and this one is at `action/action.yml`. See [releasing.md](releasing.md#the-marketplace-answer). |
| Free for public repositories | Stated on the site and enforced in billing. | open | |

## Order of work

1. Tolerant scanning.
2. Outcome record and the three numbers.
3. Isolated verification.
4. Real-repository validation, the corpus, then the open detection categories (obfuscated code,
   dependency additions, one rule format).
5. Remove write access, uninstall purge.
6. Latency, metrics, alert, staging.
7. Dogfood, sandbox, Action, Marketplace.
