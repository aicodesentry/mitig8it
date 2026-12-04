# History

This folder keeps dated reviews, plans, work packages and rollout notes, as they were written on
their dates. None of them is
maintained against the current code, and nothing here should be read as a description of how the
system behaves today. They are kept because they record what was known and decided at the time,
which the current documents do not.

For what is true now, start at [docs/README.md](../README.md).

| Document | Date | What it is |
| --- | --- | --- |
| [PRODUCT-ANALYSIS-2026-08-08.md](PRODUCT-ANALYSIS-2026-08-08.md) | 8 Aug 2026 | Product analysis of the V1 scope. |
| [DEVELOPER-READINESS-REVIEW-2026-08-14.md](DEVELOPER-READINESS-REVIEW-2026-08-14.md) | 14 Aug 2026 | Readiness review, with file and line evidence for each finding. |
| [EXECUTION-PLAN-2026-08-17.md](EXECUTION-PLAN-2026-08-17.md) | 17 Aug 2026 | The plan of work derived from that review. |
| [TASK-01-fix-production-migrations.md](TASK-01-fix-production-migrations.md) | Aug 2026 | Work package: run migrations from the release image. |
| [TASK-02-fix-suppression-repo-scoping.md](TASK-02-fix-suppression-repo-scoping.md) | Aug 2026 | Work package: scope suppressions to a repository. |
| [TASK-03-fix-webhook-dedup.md](TASK-03-fix-webhook-dedup.md) | Aug 2026 | Work package: make webhook deduplication atomic and retryable. |
| [BUG-REVIEW-2026-09-05.md](BUG-REVIEW-2026-09-05.md) | 5 Sep 2026 | The bug review the hardening pass was scoped from. |
| [HARDENING-TRACKER.md](HARDENING-TRACKER.md) | Sep 2026 | Defect-to-fix tracker for that pass, including its residual risks. |
| [HARDENING-HANDOFF.md](HARDENING-HANDOFF.md) | Sep 2026 | Handoff notes for the same pass: commands, migration sequencing, verification limits. |
| [P0-ROLLOUT-2026-03.md](P0-ROLLOUT-2026-03.md) | Mar 2026 | One-time production rollout: backfill repository access, encrypt stored tokens. |
| [P1-ROLLOUT-2026-03.md](P1-ROLLOUT-2026-03.md) | Mar 2026 | One-time switch from runtime schema changes to explicit migrations. |
| [AGENTIC-REMEDIATION-PLAN-2026-09-15.md](AGENTIC-REMEDIATION-PLAN-2026-09-15.md) | 15 Sep 2026 | Implementation specification for agentic remediation, partly superseded. |
| [AGENTIC-REMEDIATION-LEDGER-2026-09.md](AGENTIC-REMEDIATION-LEDGER-2026-09.md) | Sep 2026 | Progress ledger for that work, with observed results. |
| [INTEGRATION-NOTES-2026-09-24.md](INTEGRATION-NOTES-2026-09-24.md) | 24 Sep 2026 | Notes on integrating eighteen pull requests onto one branch. |
| [CODESENTRY-NAMESPACE-INVENTORY-2026-09.md](CODESENTRY-NAMESPACE-INVENTORY-2026-09.md) | Sep 2026 | Inventory of every `codesentry` string and a staged rename plan. |
| [TIER2-DETECTION-PLAN-2026-09.md](TIER2-DETECTION-PLAN-2026-09.md) | Sep 2026 | Plan for the next tier 2 rule categories. Open items moved to the roadmap. |
| [PRODUCT-AUDIT-2026-10-20.md](PRODUCT-AUDIT-2026-10-20.md) | 20 Oct 2026 | Product and website audit. Screenshots in `assets/product-audit-2026-10-20/`. |

Residual risks recorded in `HARDENING-TRACKER.md` and `HARDENING-HANDOFF.md` that are still open
are carried forward in [known-debt.md](../architecture/known-debt.md).
