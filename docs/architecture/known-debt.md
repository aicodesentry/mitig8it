# Known engineering debt

This page lists engineering debt in mitig8it that is known and deliberately not fixed yet: what each item is, where it lives, and why it was left. It is for contributors choosing what to work on and for reviewers who want to know whether a weakness is already understood. Every item was checked against the code on 2026-12-04; remove an item in the same pull request that fixes it.

None of these is a correctness defect under the loads the system has seen. They are cost, clarity and drift risks.

## Pinned pool connection

**What.** `claimNextQueuedRun` checks a client out of the pg pool, takes a session-scoped `pg_try_advisory_lock`, commits the claim, and hands the caller a `releaseLease()` closure. The connection stays checked out for the whole analysis, because a session advisory lock dies with its session. Analysis concurrency is therefore bounded by pool size, not worker capacity.

**Where.** `services/api-service/src/db/analysisRuns.js`, `claimNextQueuedRun`.

**Why deferred.** This is what makes the lease correct: a crashed connection releases its lease, and a slow live worker cannot be reclaimed. The concurrency cost is bounded in the orchestrator and covered by `tests/analysisQueueConcurrency.test.js`. Replacing it (a lock on a separate connection, or a lease table with heartbeats) changes the recovery semantics and needs its own test pass.

## N+1 persistence

**What.** Findings are persisted one at a time. `persistAndFilter` calls `upsertFinding` per finding, and each call issues a select and then an update or insert, so a 200-finding pull request is more than 200 sequential round trips. The same shape appears in `applySuppressions` and in remediation `persistEvidence`.

**Where.** `services/api-service/src/services/prAnalysisOrchestrator.js` (`persistAndFilter`, `applySuppressions`), `services/api-service/src/db/findings.js` (`upsert`), `services/api-service/src/db/remediation.js` (`persistEvidence`).

**Why deferred.** Finding counts per pull request are small in practice. The batched form already exists (`snapshotRun` inserts a whole run with one `jsonb_array_elements` statement), so the change is mechanical when volume justifies it. It touches the dedup and fingerprint path, which has the most behavioural tests.

## No shared failure classifier

**What.** Several independent decisions about whether an error is retryable, with no shared module: `isTransientInfrastructureError` in the analysis orchestrator (automatic analysis retry), an inline chain in `remediationWorkflow.js` that chooses `queued` or `inconclusive`, and the read-retry logic in the github-service.

**Where.** `services/api-service/src/services/prAnalysisOrchestrator.js`, `services/api-service/src/services/remediationWorkflow.js`, `services/github-service/src/services/githubInternalOperations.js`.

**Why deferred.** They answer different questions. Fail-closed analysis deliberately treats fewer errors as transient than a read-retry loop does. Unifying them means first writing down which question each caller asks, which is a design task, not a refactor.

## Contracts package

**What.** The repair request and policy shape is declared twice: as Pydantic models in the remediation service and as `DEFAULT_POLICY` plus a hand-built payload in the api-service. Only a test that reads the exported JSON Schema across the service boundary keeps them aligned.

**Where.** `services/remediation-service/src/models.py` and `contracts/repair-request.schema.json`; `services/api-service/src/services/remediationPolicy.js` and `remediationWorkflow.js`; the sync check is `services/api-service/tests/repairRequestContract.test.js`.

**Why deferred.** The copies already differ: `max_snapshot_files` (120 in `DEFAULT_POLICY`, 500 in `RepairPolicy`), `max_file_bytes` (500000 against 512000), `max_snapshot_bytes` (500000 against 10000000) and `max_output_chars` (64000 against 2000000). `max_context_tokens` is on the Node policy but on the Python `RepairLimits`. In every case the api-service value is tighter, so requests stay inside what the service accepts. A shared package means a release process for two languages, which is not worth it while one repository holds both. The risk is that the next difference goes the other way.

## Large modules

**What.** Several modules carry more than one responsibility and are too large to hold in your head.

**Where.** By line count on 2026-12-04, excluding generated protobuf: `services/remediation-service/src/templates.py` (1,713), `services/api-service/src/services/prAnalysisOrchestrator.js` (1,672), `services/remediation-service/src/patches.py` (1,506), `services/github-service/src/services/githubInternalOperations.js` (1,441), `services/api-service/src/db/remediation.js` (1,247), `services/remediation-service/src/agent/loop.py` (1,244), `services/remediation-service/src/engine.py` (1,188), `services/remediation-service/src/executions.py` (955).

**Why deferred.** These files change most often. Splitting them during active work makes every concurrent branch conflict, and a pure move makes history harder to read for no behavioural gain.

## RLS cast

**What.** Every tenant row-level security policy casts the column, not the setting: `installation_id::text = current_setting('app.tenant_id', true)` and `ra.user_id::text = current_setting('app.user_id', true)`. The b-tree indexes on `installation_id` and `repository_access(user_id)` cannot serve the predicate, and a malformed `app.tenant_id` silently matches nothing instead of raising.

**Where.** `services/api-service/migrations/0013_remediation_control_plane.sql`, `0014_remediation_control_plane_hardening.sql` and `0022_remediation_job_evidence.sql`.

**Why deferred.** Matching nothing is the safe direction for a security predicate, and the tables are small. A fix needs a new migration and a decision on what a malformed tenant setting should do.

## Frontend memoization

**What.** `RemediationPanel` recomputes a full O(n times m) longest-common-subsequence diff for every changed file on every render, with no `useMemo`. It re-renders on each poll tick and each state change, and rebuilds its filters and file grouping each time.

**Where.** `frontend/src/components/RemediationPanel.jsx`; the diff is `longestCommonRows` in `frontend/src/lib/lineDiff.js`.

**Why deferred.** Diffs are small, the panel is one route, and no slowness has been reported. Other pages (`DashboardPage`, `PullRequestFindingsPage`, `RepositoriesPage`) memoize equivalent work, so this is an inconsistency.

## Mock-heavy unit tests

**What.** Part of the unit layer asserts against mocks, not behaviour. `analysisRunsQueue.test.js` mocks the database module and dispatches on SQL substrings, so tests named for session leases and skip-locked claims only assert that a string containing `pg_try_advisory_lock` reached a fake client. The frontend remediation panel tests mock the whole API surface.

**Where.** `services/api-service/tests/analysisRunsQueue.test.js`; also `tests/remediation.test.js` and `tests/analysisTransientRetry.test.js`; `frontend/src/components/__tests__/RemediationPanel.test.jsx`.

**Why deferred.** Real-Postgres integration suites (`tests/integration/access.integration.js`, `remediation.integration.js`) cover the same paths, and the mock layer keeps most CI jobs fast without a database. What is missing is a note in those test files saying their assertions are structural.

## Quadratic work

**What.** Loops whose cost is quadratic in inputs that are currently small.

| Location | Symbol | Shape |
| --- | --- | --- |
| `services/analysis-service/src/finding_quality.py` | `cluster_findings` | Each finding is compared with every member of every existing cluster. Runs on every analysis. |
| `services/remediation-service/src/patches.py` | `combine_patch_bundles` | Per path, per patch, per changed range, scanning all accepted ranges. |
| `services/remediation-service/src/patches.py` | `bundles_conflict`, `_bundle_ranges` | Recomputes a line diff for every accepted bundle on every call. |
| `services/remediation-service/src/engine.py` | candidate acceptance loop | Calls `bundles_conflict` once per pass. |
| `services/remediation-service/src/patches.py` | `_occurrences` | Naive substring search over file lines, used by `locate_hunk`. |
| `services/remediation-service/src/splitting.py` | `is_import_only`, `attribute_hunks` | List scans inside list comprehensions. |

**Why deferred.** Remediation inputs are bounded by policy (`max_files` 5, `max_changed_lines` 200). `cluster_findings` scales with the number of findings in a pull request, so it is the one to fix first if analysis latency becomes a complaint.

## Quarantined tier 1 rules

**What.** Six tier 1 rules were measured on real code and were wrong too often to post. They still run and are counted, but nothing they produce reaches a reviewer (see [the posting policy](../services/analysis-service.md#rules-and-the-posting-policy)). Each carries its `precision_evidence` in `services/analysis-service/src/security_rules.py`.

| Rule | Why it was quarantined |
| --- | --- |
| `null.pointer.deref` | A method-chain detector, not a null check. 85 of 134 replay findings, all 19 sampled wrong. |
| `authz.missing_function_level` | Reduces to "the line contains `.destroy(` or `.remove(`"; every sampled finding was stream or connection teardown. |
| `integer.overflow` | Reduces to "the line contains `parseInt`", with no true positive in the corpus. |
| `concurrency.shared_state` | `global\s+\w+` matches English prose and comments. |
| `path.traversal.user_path` | Precision 0.43 on the vulnerable corpus; the false positives come from the `\{` alternative, which also carries its only true positive. |
| `rate_limit.missing` | Reduces to "the line contains `/login` or `/auth`"; its whole replay output was fixtures and docs. |

The measurements are in [real-repo-replay-2026-09.md](../validation/real-repo-replay-2026-09.md) and [vulnerable-corpus-2026-09.md](../validation/vulnerable-corpus-2026-09.md).

**Why deferred.** Each needs a rule design, not a regex fix: knowing what can be null, what a route handler is, or what a declaration is. Re-enabling one needs its cases in `benchmarks/tier1-precision/cases.json`, the gate green, and the evidence in [benchmarks/rule-quality/README.md](../../benchmarks/rule-quality/README.md).

## Detection gaps

From the September 2026 vulnerable-corpus run ([vulnerable-corpus-2026-09.md](../validation/vulnerable-corpus-2026-09.md)), still open:

- **Command injection through a variable.** `cwe-78.js-exec-interpolated` requires the interpolation inside the `exec` call. A command built on one line and run on the next is missed. Matching `exec($VAR)` for any variable gives very low precision, so this needs one hop of data flow, which the pattern engine does not provide.
- **One tier 1 finding per rule per file.** `pattern_findings` in `services/analysis-service/src/main.py` emits at most one finding per rule per file. It keeps a file with fifty weak hashes from producing fifty comments, and it caps recall on any file with more than one instance.
- **Rules the corpus could not decide.** `xss.unsafe_html_render`, `auth.bypass.missing_check` and `opengrep.cwe-798.hardcoded-secret-js` post with too few adjudicated findings to measure precision. A larger hand-read sample is the cheapest way to settle them.
- **Older tier 2 rules have no `internal_type`.** The rules in `javascript.yml` and `python.yml` declare none, so the finding's `internal_type` is the check id, a category that nothing else groups with. `tests/test_tier2_rule_metadata.py` only covers the coverage files. `scripts/replay/score.py` works around it by deriving the class from the CWE.

## Remediation proofs need dependency-free modules

**What.** Remediation is off in production, but in development most findings get no proof. The sandbox has no `node_modules` or site-packages, so a proof can only load a module whose imports are all standard library. In the September 2026 measurement, 84 findings were refused as `dependency_not_available_in_sandbox`, and every verified pair was a dependency-free configuration module.

**Where.** `services/remediation-service/src/proofs.py` and `sites.py`; the measurements are in [pairs-2026-09.md](../validation/pairs-2026-09.md).

**Why deferred.** Installing dependencies was measured and rejected: 80 of 81 modules became loadable, but verified pairs stayed at 8, and it would add a package-registry fetch over a tree chosen by the pull request author. `policy.install_dependencies` exists, defaults to `false`, and is implemented only for the development-only local driver. The largest remaining refusal is `module_scope_source_not_controllable`, a secret at module scope that a proof cannot make the module read differently.

## Remediation evidence and audit

- Sandbox check output tails are stored in `remediation_job_evidence` truncated but not redacted, so on a customer repository a harness assertion could echo repository values. Redact or hash values before persisting (`tail` and `buildEvidenceRecords` in `services/api-service/src/services/remediationWorkflow.js`).
- Inline fix publication (`services/api-service/src/services/remediationInlineFixes.js`) writes no `audit_logs` row; apply, merge and feedback do.
- (Not rechecked against the database.) A 2026-09-22 audit found two old jobs with numeric gRPC status codes in `failure_reason.code` and one candidate with the legacy bare-array `file_manifest` shape. Normalize or supersede those rows before relying on string comparisons.
