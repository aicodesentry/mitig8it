# Roadmap

This page lists the open work on mitig8it, for anyone who wants to know what is planned or where
to help. It is derived from [docs/production-readiness.md](docs/production-readiness.md), which
holds the full checklist with the bar each item has to clear and the evidence behind it. Of the 31
items there, 4 are done, 15 are in progress and 12 are open; the 27 that are not done are below.
An item leaves this page only with a merged pull request or a recorded live check.

## Correctness on unfamiliar input

| Item | What is left |
| --- | --- |
| Tolerant scanning | Parse warnings and per-file timeouts become limitations. Not yet certified that only configuration errors fail closed. |
| Real-repository validation | Precision of posted findings is 0.97; recall is the gap. The recall baseline hits 105 of 171 labelled vulnerabilities, 90 from rules allowed to post. By class: [docs/validation/vulnerable-corpus-2026-09.md](docs/validation/vulnerable-corpus-2026-09.md). |
| Rule publication policy | 194 rules are frozen legacy exceptions without holdout evidence and 35 are quarantined. No rule has yet qualified under the 0.95 Wilson bound. |
| Tier 2 coverage | 191 in-house rules. Full OWASP-class coverage across JavaScript, TypeScript, Python and templates is not reached. |
| Obfuscated and dynamic code | Not started. No rule covers this category. |
| Dependency additions | An offline lockfile check emits three quarantined signals. Measuring them, and the tier 3 judgment, are not done. |
| One rule format | XXE has four rules. Tier 1 is still regex and has not been ported to the tier 2 engine. |
| Evaluation corpus | 81 fixtures against a release manifest asking for 120 externally reviewed cases, 20 supported per family, 30 negatives and 30 adversarial. No family reaches 20 and there are no external review signatures. |

## Trust

| Item | What is left |
| --- | --- |
| Isolated verification | There is no isolated sandbox on AWS, so remediation does not run in production. The Kubernetes Job driver has no cluster to run on. |
| No write access to code | The write paths are removed. The App's Contents permission still has to be set to read-only, which is an owner action. |
| Uninstall deletes data | The purge across 25 tables is built and integration-tested. Not signed off. |
| Outcome record | Partly shipped. |
| Three product numbers | The roll-up, endpoint and dashboard tiles exist. The per-rule breakdown is not certified. |
| Secrets handling | Blocked on an owner action: the model key rotation. |

## Operations

| Item | What is left |
| --- | --- |
| First review latency | Target under 20 seconds. Not measured. |
| Metrics reach a dashboard | Ten product metrics are exposed. Nothing scrapes them in production. |
| One alert that matters | "Reviews failing" and "reviews stalled" rules are written. No alert is deployed. |
| Structured logs with correlation | Ids propagate across all three services and logs reach CloudWatch. Not signed off. |
| Staging environment | None exists. |
| Database backup and restore drill | Not started. |
| Runbooks exercised | Not started. |
| Row-level security enforced | The deploy provisions and verifies a `NOBYPASSRLS` runtime role. A recorded check of the live deployment is missing. |

## Distribution

| Item | What is left |
| --- | --- |
| Public dogfood | The Action reviews this repository's own pull requests. The App does not yet review every pull request on `aicodesentry/mitig8it`. |
| GitHub Action | The release workflow exists and has never run: no `v*` tag, no published image, no measured cold start. Owner steps: [docs/releasing.md](docs/releasing.md). Trial defects: [docs/validation/action-trial-2026-09.md](docs/validation/action-trial-2026-09.md). |
| Public sandbox | Not started. |
| Marketplace listing | Blocked on an owner decision: the Marketplace needs `action.yml` at the repository root. See [docs/releasing.md](docs/releasing.md#the-marketplace-answer). |
| Free for public repositories | Not started. Not stated on the site and not enforced in billing. |

## Order of work

1. Tolerant scanning.
2. The outcome record and the three numbers.
3. Isolated verification.
4. Real-repository validation, the corpus, then the open detection categories.
5. Remove write access, uninstall purge.
6. Latency, metrics, alert, staging.
7. Dogfood, sandbox, Action, Marketplace.

Known engineering debt that was deliberately deferred is a separate list:
[docs/architecture/known-debt.md](docs/architecture/known-debt.md). Eight bounded pieces of it are
written up as starting points in
[docs/contributing/good-first-issues.md](docs/contributing/good-first-issues.md).
