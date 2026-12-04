# mitig8it remediation service

This is the reference for the remediation (repair) service: what it does, which findings it repairs and how each repair is shown to be one, when it refuses, the verification levels, the settings on the API and on the service, and how to run and test it. It is for contributors working on the service and for operators deciding whether to turn it on. Protocol details live in [contracts/](contracts/); operating procedures live in [docs/runbooks/remediation.md](../../docs/runbooks/remediation.md).

## Current state

Remediation is off in production. On the AWS host the API runs with `REMEDIATION_ENABLED=false`, and the `remediation` container is in an opt-in compose profile (`infrastructure/aws/host/docker-compose.yml`) that `deploy.sh` does not start. That profile sets `SANDBOX_DRIVER=local` with `DEPLOY_ENVIRONMENT=production`, a combination the service refuses at startup, so it cannot run there until an isolated sandbox exists on AWS. The service runs locally through the root `docker-compose.yml`.

Publishing is also closed in code: the API's `publish` and `auto_generate` capabilities require `services/api-service/src/quality-release.json` to say `remediation_release_verified: true`, and it says `false`. See [docs/runbooks/remediation-release-evidence.md](../../docs/runbooks/remediation-release-evidence.md).

## What the service does

The API sends the service an exact-commit snapshot of a pull request (the full Git tree metadata plus the bounded file contents it needs) and the confirmed findings to repair. The service:

1. Classifies each finding into a repair family and a language, and skips with a reason code anything it cannot repair.
2. Groups the remaining findings by shared files, and for each group writes a regression test (a "proof") and a deterministic patch (a "template") itself, before any model call.
3. Sends only the findings the template pass did not prove to a language model, through a bounded tool loop with no GitHub, database, cloud, or shell tool.
4. Has every candidate verified by a separate sandbox broker: each regression test must fail on the original tree and pass on the patched tree. Workflow files are verified by static assertion instead (see below).
5. Returns one candidate per proven finding, with authenticated evidence and the exact Git tree the fix produces.

The service only proposes. It never writes to a repository, and it never executes repository code in its own API process; execution belongs to the sandbox driver. The API publishes a verified fix as a GitHub suggestion under the finding's inline comment, and a person applies it with GitHub's **Commit suggestion** button. The GitHub App has no write access to repository contents.

## Repair families

A finding is classified into one of eight families from its rule ID, CWE, category, title, message, and internal type (`rule_family` in `src/families.py`). The affected file's extension decides the language: `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` are JavaScript; `.py` is Python; a `.yml` or `.yaml` file under `.github/workflows/` is a workflow. A `.yml` file anywhere else is not a repair target. A group that mixes languages is split by language.

| Family | CWE | JavaScript | Python | Workflow | Shown to be a repair by |
| --- | --- | --- | --- | --- | --- |
| `sql_parameterization` | 89 | yes | yes | no | execution |
| `command_arguments` | 78 | yes | yes | no | execution |
| `path_containment` | 22 | yes | yes | no | execution |
| `hardcoded_credential` | 798 | yes | yes | no | execution |
| `code_injection_eval` | 95 | yes | yes | no | execution |
| `password_hashing` | 916 | yes | yes | no | execution |
| `cookie_flags` | 614, 1004 | yes | yes | no | execution |
| `workflow_hardening` | (by rule) | no | no | yes | static assertion |

`LANGUAGE_FAMILIES` in `src/families.py` is the table. A family is listed for a language only once the harness can observe the repair, because that observation is the proof. The assertion each family's test must make is in `FAMILY_ASSERTIONS` and `PYTHON_FAMILY_ASSERTIONS` and is quoted to the model verbatim.

| Family | What the repair does | What the regression test proves |
| --- | --- | --- |
| `sql_parameterization` | The interpolated value becomes a bound parameter (`pg` `$1`, sqlite3 `?`, psycopg `%s`, SQLAlchemy `:p1`). | The recorded query text does not carry the payload and the bound values do. |
| `command_arguments` | The command string becomes a program and an argument array (`execFile`, `spawn` without `shell: true`, a Python argv list without `shell=True`). | The recorded child ran with an argv array, no shell string, and the payload as its own element. |
| `path_containment` | The path is resolved against the base directory and refused unless it stays inside. | A traversal payload records no filesystem read at all and is refused, while a legitimate name is still read. |
| `hardcoded_credential` | The literal is replaced by an environment read (`process.env.NAME`, `os.environ["NAME"]`). | The module read that variable, the literal is gone from the file, and an exported constant reads back as the supplied value. |
| `code_injection_eval` | The string is parsed as data instead of run (`JSON.parse`, `ast.literal_eval`). | Nothing was compiled or run, and a document the code needs still parses. |
| `password_hashing` | A fast unsalted digest of a password becomes a salted key derivation (`crypto.scryptSync`, `hashlib.scrypt`), and the module's own comparisons become a verifier. | Two hashes of one password differ, the password reached the KDF and no fast digest, and the verifier accepts the password and rejects a wrong one. |
| `cookie_flags` | The cookie options gain `httpOnly`, `secure`, and `sameSite: 'lax'` (Flask `secure=True, httponly=True, samesite="Lax"`), or the named Django or Flask setting becomes `True`. | Every recorded cookie of that kind carries all three flags. |
| `workflow_hardening` | Repairs a mutable action reference, an expression interpolated into a `run:` script, a privileged checkout of the pull request's code, or a write grant under `pull_request_target`. | Nothing runs. The rule that flagged the line no longer matches, no new rule matches, and nothing else in the file changed. |

CWE-1275 (`SameSite=None`) is deliberately outside `cookie_flags`: `None` is how a cookie is made to travel cross-site on purpose, and lowering it would break that flow.

Both the service's default policy and the API's policy list `.github/` as a forbidden path prefix, so a workflow finding is skipped as `protected_path` unless the caller's policy removes that prefix.

## How a repair is written and proven

For every supported finding the service first writes both halves itself, before any model call, and records which path produced each candidate.

- `src/sites.py` derives the enclosing site over the exact snapshot: an Express route handler or a Flask view first, then the enclosing function, `const` binding, `exports.name` assignment, or class or object method, then module scope. At module scope the sink runs on import, and the proof drives it by setting what the module reads (environment, argv, or a stubbed relative module) before loading it. It raises `SiteError` rather than guessing.
- `src/proofs.py` emits one harness regression test per finding from that site, using the family's payload and assertion. The proof is handed to the model as part of the task and is always the test that runs for that finding; a test the model writes runs beside it, never instead of it.
- `src/templates.py` attempts a deterministic hunk per family from the recognized code shape at the finding, and declines a shape it does not recognize.
- The template hunks of a group are combined, bundled with the proofs, and verified exactly like a model proposal. A finding they prove ships as a template candidate and costs zero tokens. The rest go to the model with their proofs and, where a template failed, its failure output.
- A finding still unproven after the group pass gets one focused single-finding model run (`max_attempts: 2`, no revisions, a slice of the remaining budget), unless the model deliberately abstained.

A proof is written only for a module the sandbox can load: what the import pulls in has to be Node built-ins, the harness fakes, and repository files. TypeScript loads through Node's own type stripper, so the sandbox needs no TypeScript toolchain; `.jsx`, `.tsx`, and files using `enum`, `namespace`, or constructor parameter properties cannot be loaded that way.

### Generated regression tests

Most repositories ship no verification fixture, so every candidate carries a generated regression test and the engine derives the rest of the check set from the candidate.

- `propose_patch` requires `regression_tests: [{finding_id, path, content}]`, one per finding the patch repairs. The path must be `.mitig8it/regression/<name>.test.{js,cjs,mjs}` (JavaScript) or `.mitig8it/regression/<name>.test.py` (Python) and must not already exist in the snapshot. A test may import only the language's standard library or built-ins, repository modules, and the service harness. A test that needs `supertest`, `express`, `pg`, `pytest`, `flask`, `requests`, or a test framework is rejected as `missing_dependency`, and one that only reads the file as text is rejected.
- The sandbox has nothing installed, so the service materializes a dependency-free harness next to the tests in both workspaces: `.mitig8it/harness.js` for JavaScript ([contracts/test-harness-v1.md](contracts/test-harness-v1.md)) and `.mitig8it/harness.py` for Python, which is also the test runner ([contracts/test-harness-python-v1.md](contracts/test-harness-python-v1.md)). The harness fakes the frameworks, drivers, process, filesystem, and crypto calls each family touches, records every call, and never runs code a string would compile. A proposal that writes to a harness path is rejected as `harness_path_protected`.
- Each test runs as its own `exploit` check with a 60-second timeout on both trees. A finding is proven when its test fails on the original tree and passes on the patched tree. The candidate claims exactly the proven findings.
- Every changed `.js`, `.cjs`, and `.mjs` file also gets a `node --check` `typecheck` check, and every changed `.py` file a `python3 -m py_compile` check. With `run_repository_tests: true` and a root `package.json` `scripts.test`, the repository's own suite runs as an `existing_test` check on both trees. Policy-supplied `verification_checks` still run; the derived checks are additive.
- Before verification, every changed file passes parse-only syntax and static undefined-name checks on the service host. Nothing on the service host loads repository modules or runs generated tests (`load_checks` is false on every production construction path).

A candidate with no proven finding is never `ready`: it is `inconclusive` with `regression_test_not_reproducing` when a test also passed on the original tree, and `failed` when every test still failed on the patched tree. Set the policy's `require_generated_regression_test: false` to require a policy-supplied `exploit` and `behavior` check instead.

## When the service abstains

Per-finding skips are returned in the response's `skipped: [{finding_id, code, message}]` list and appear on the pull request as a `No automatic fix: <reason>` line. Selection-time skips cost no budget and no model call.

| Reason code | Meaning |
| --- | --- |
| `unsupported_rule_family` | The finding is outside the eight families, or its family is not repaired for that language. |
| `rule_family_disabled` | The family is not in the policy's `allowed_rule_families` (API: `REMEDIATION_ALLOWED_RULE_FAMILIES_JSON`). |
| `affected_source_missing` | The affected file is absent from the snapshot. Findings whose files are present are still repaired. |
| `protected_path` | Policy will not change that file (a test directory, a lock file, a CI or infrastructure path), so no repair could be applied. Decided before either half is generated. |
| `unsupported_language` | The file is not JavaScript, Python, or a GitHub Actions workflow. |
| `pg_dependency_not_proven` | A JavaScript SQL repair whose snapshot has no `package.json` declaring `pg`. |
| `ambiguous_query_api` | A Python query that reaches no known driver `execute()` (sqlite3, psycopg, SQLAlchemy, Django), so the placeholder style cannot be chosen safely. |
| `shell_pipeline_unsupported` | The command carries a pipeline, redirection, separator, or substitution that no argument list can express. |
| `model_authored_command` | The command is text a language model returned (an `llm-output-shell` rule), so the fix is an allowlist, not an argument list. |
| `dynamic_code_unsupported` | A JavaScript `new Function`, `new vm.Script`, or `vm` compile call, which hands back something called later, so no data parser can stand in for it. |
| `password_hash_used_for_lookup` | The password digest is looked up in a store rather than compared; a salted hash can never be looked up. |
| `password_hash_called_from_other_module` | Another module calls the hashing function, and changing what it returns would break those callers. |
| `cookie_samesite_none_is_deliberate` | The cookie sets `SameSite=None` on purpose. |
| `budget_exhausted` | The group's share of the job budget fell below the per-group floor, so no agent ran for it. |
| `not_repaired` | No regression test reproduced the finding, so no candidate claims it. |
| `regression_test_not_reproducing` | The finding's test also passed on the original tree, so it proves nothing. |
| `dependent_hunk_unproven` | The finding was proven only together with a hunk owned by an unproven finding, which never ships. |
| `overlapping_candidates` | The group's patch changes a line range an accepted candidate already changes. |
| `static_assertion_not_combined` | The job also produced an executed candidate, and a batch carries one kind of evidence, so the statically asserted candidate is dropped. |

A group whose model run abstained or failed carries the agent's own reason code instead (for example `eval_semantics_unknown`, `repeated_tool_rejection`, `budget_cap_exceeded`). When no finding is supported and all skips share one reason, the whole response is `unsupported` with that reason.

## Verification levels

Every candidate's evidence carries `verification_level`. Levels are ordered weakest first: `static_assertion`, `development_unverified`, `independent_sandbox`.

| Level | Produced by | Meaning |
| --- | --- | --- |
| `independent_sandbox` | The Kubernetes and gVisor driver | Each check ran in its own one-use gVisor pod with a digest-pinned runner image, denied network, and a read-only root filesystem. |
| `development_unverified` | The local subprocess driver | Checks ran as ordinary subprocesses with no network, kernel, or filesystem isolation and no resource limit beyond a wall-clock timeout. A pipeline integrity signal, not release evidence. Accepted only when the policy sets `allow_development_verification` (API: `REMEDIATION_ALLOW_DEVELOPMENT_VERIFICATION=true`). |
| `static_assertion` | The verifier itself, never a sandbox driver | Nothing ran. The rule that produced the finding was re-run over the original and patched file by the analysis service, and the five clauses in [contracts/repair-v1.md](contracts/repair-v1.md#static-assertion) held. Reached only by `workflow_hardening` or by a finding whose executed proof was refused for a recorded reason. Accepted unless the policy sets `allow_static_assertion_verification: false`. |
| `none` | Refusals and jobs with no candidate | Nothing was verified. |

No result has ever carried `independent_sandbox`: no Kubernetes sandbox has been deployed. Evidence that claims the removed `isolated_job` level, or any unknown level, is refused as invalid evidence.

The static assertion needs the analysis service's rule oracle: `ANALYSIS_SERVICE_URL` plus `ANALYSIS_SERVICE_INTERNAL_SECRET` (falling back to `GITHUB_SERVICE_INTERNAL_SECRET`) for `POST /verify/static-assertion`, or the analysis source importable in-process (`MITIG8IT_ANALYSIS_SRC`). Without one, the candidate is `inconclusive` with `static_assertion_rule_not_evaluated`.

## Grouping and multiple candidates

Findings are grouped into connected components before any agent runs: two findings are connected when they name any file in common, counting the affected file and every path the scanner trace names. One bounded agent loop runs per group, sequentially, so two agents never propose conflicting edits to one file.

The job's tool-call, token, and USD budgets are split evenly across groups with a per-group floor. The first group always runs; a later group whose share falls below the floor is reported `budget_exhausted`. Spend reservations are job-wide, so a resumed multi-group job cannot exceed the job budget.

Every hunk names the finding it fixes (`finding_id`). After the group verification, `src/splitting.py` attributes each hunk to a finding (an import-only hunk is shared by every finding that uses a name it binds), drops every hunk owned by an unproven finding, and rebuilds one candidate per proven finding. Each candidate is verified on its own unless its tree is one already verified. A candidate therefore never carries a hunk its evidence does not cover, and a reviewer can apply one finding's fix without the others. The candidates are then combined into one tree and verified again, because per-candidate evidence does not cover their interaction.

## Evidence

A response carries `evidence` with these keys:

| Key | Contents |
| --- | --- |
| `context_manifest_digest` | The bound snapshot's manifest digest |
| `candidate_snapshot_digest` | The candidate tree digest from the combined verification run |
| `head_tree_oid`, `verified_tree_oid` | The tree the request was bound to, and the tree the batch applies |
| `verification_level` | See above |
| `verification_run` | The combined run's check results and evidence digest |
| `batch_manifest` | The immutable manifest, including `file_manifest` with full `contents_base64` and `blob_oid` per changed file |
| `agent_trace` | One entry per tool call, with argument digests only. A template pass is one `template_patch` step at sequence 0 |
| `usage` | `input_tokens`, `output_tokens`, `provider_request_ids`. All zero for a group the templates proved |
| `budget_reservation` | Reserved against settled spend per provider call |
| `limitations` | Every required check that did not run, and why |
| `generated_tests` | The regression tests, tracked separately from the application files |
| `groups` | One entry per group |

Each `groups[]` entry carries `group_index`, `finding_ids`, `state`, `reason`, `candidate_id`, `candidate_ids`, and where they apply `language`, `repaired_finding_ids`, `unproven_findings`, `coverage`, and `reason_evidence`. `reason_evidence` shows the template-first path: `proofs` (`service`, or `model:<reason>` when the site could not be derived), `templates` (`proven`, `not_proven`, `rejected:<code>`, `not_attempted:<reason>`), `candidate_sources` (`template`, `model`, or `retry` per proven finding), and `retries`.

A refusal or a run with no candidate still carries `verification_level: "none"`, `context_manifest_digest`, `agent_trace`, `usage`, and `groups`, so a job that repaired nothing can still be diagnosed.

The API persists this evidence per attempt in `remediation_job_evidence` and serves it from `GET /api/remediations/:id/evidence` in any job state, including a job that repaired nothing. It returns the job state, stage, head and base SHA, attempt count, reason, a `records[]` index of what was recorded on which attempt, and the `groups`, `verification`, `agent_trace`, `usage`, `budget_reservation`, and `candidates` payloads. A payload above 256 KB is dropped at persistence time rather than truncated. Nothing this route returns can be applied. Start any investigation there; the runbook's [diagnosing a job](../../docs/runbooks/remediation.md#diagnosing-a-job) section says what to look for in each payload.

## API-side settings

The API decides whether remediation runs and what policy it sends. Flags are false unless the value is exactly `true`.

| Flag | Effect |
| --- | --- |
| `REMEDIATION_ENABLED` | Global kill switch. Every capability is off while it is false. |
| `REMEDIATION_GENERATE_ENABLED` | Generate repair candidates (the `generate` capability). Defaults to `true` in the local compose stack. |
| `REMEDIATION_PUBLISH_ENABLED` | Show candidates and evidence in the app, and publish each verified fix under its finding's inline comment on GitHub. |
| `REMEDIATION_ALLOW_DEVELOPMENT_VERIFICATION` | Accept `development_unverified` candidates. Required by any stack using the local sandbox driver. |
| `REMEDIATION_ALLOW_STATIC_ASSERTION_VERIFICATION` | On unless set to `false`. Set `false` to show reviewers only executed fixes. |
| `REMEDIATION_WORKER_INPROCESS` | Runs the API's control-plane loop (outbox dispatch and reconciler) inside the API process. |
| `REMEDIATION_WORKER_ENABLED` | Required by the standalone `node src/workers/index.js` process, which refuses to start without it. Set it on `api-worker`, not on the API. `REMEDIATION_WORKER_INPROCESS` does not read it. |

Capabilities, as computed in `src/services/remediationPolicy.js`:

- `generate` needs `REMEDIATION_ENABLED`, `REMEDIATION_GENERATE_ENABLED`, and the repair dependency: `REMEDIATION_SERVICE_URL`, `REMEDIATION_SERVICE_INTERNAL_SECRET`, the GitHub service address and `GITHUB_SERVICE_INTERNAL_SECRET`, `REMEDIATION_SANDBOX_IMAGE_DIGEST`, both token price variables, and parseable checks and family JSON.
- `publish` needs `REMEDIATION_ENABLED`, `REMEDIATION_PUBLISH_ENABLED`, the repair dependency, and release evidence (`quality-release.json`).
- `auto_generate`, which queues a job automatically after an analysis is published, needs all of the above together.

`GET /api/pull-requests/:id/remediations` and `GET /api/remediations/:id` return a capability report naming, per capability, whether it is enabled and which of `global_kill_switch_off`, `feature_flag_off`, `dependency_not_configured`, or `release_evidence_missing` is why not. The report also lists `rule_families_excluded_by_policy`: families this build can repair that an explicit `REMEDIATION_ALLOWED_RULE_FAMILIES_JSON` leaves out. The API logs the same list once at startup.

Other API settings:

| Setting | Default | Purpose |
| --- | --- | --- |
| `REMEDIATION_SERVICE_URL`, `REMEDIATION_SERVICE_INTERNAL_SECRET` | none | Where the repair service is and the shared secret sent to it (as a bearer token and as `x-internal-secret`) |
| `REMEDIATION_SERVICE_TIMEOUT_MS` | `45000` | HTTP timeout for calls to the repair service |
| `REMEDIATION_SANDBOX_IMAGE_DIGEST` | none | Digest-pinned runner image the policy requires; needed for `generate` even with the local driver |
| `REMEDIATION_INPUT_USD_PER_MILLION_TOKENS`, `REMEDIATION_OUTPUT_USD_PER_MILLION_TOKENS` | none | Provider prices for spend accounting; needed for `generate` |
| `REMEDIATION_ALLOWED_RULE_FAMILIES_JSON` | all eight families | JSON array narrowing the families |
| `REMEDIATION_VERIFICATION_CHECKS_JSON` | `[]` | Extra fixed-argv checks per repository |
| `REMEDIATION_REQUIRE_GENERATED_REGRESSION_TEST` | `true` | Set `false` to require policy checks instead of a generated test |
| `REMEDIATION_RUN_REPOSITORY_TESTS` | `false` | Run the repository's own `npm test` on both trees |
| `REMEDIATION_PROTECTED_BRANCH_PATTERNS_JSON` | `[]` | Branch patterns (`*`, `?`) remediation will not act on |
| `REMEDIATION_POLICY_VERSION` | `remediation-v1-disabled` | Policy version recorded with each job |
| `REMEDIATION_REPAIR_MEMORY_EXPIRY_DAYS` | `90` | Retention of observed repair feedback |
| `REMEDIATION_DISPATCH_MODE` | `inprocess` | Outbox dispatch. `inprocess` is the only implemented mode. `cloud_tasks` is accepted only with `REMEDIATION_DISPATCHER_MODULE` naming a module that exports a dispatch function; none ships, so without it the worker fails with `DISPATCH_MODE_NOT_IMPLEMENTED`. |
| `REMEDIATION_WORKER_POLL_MS` | `5000` (min `1000`) | Control-plane poll interval |
| `REMEDIATION_RECONCILE_INTERVAL_MS` | `60000` (min `1000`) | Reconciler sweep interval |
| `REMEDIATION_OUTBOX_MAX_ATTEMPTS` | `5` | Outbox delivery attempts before dead-lettering |
| `REMEDIATION_WORKER_ID` | `remediation-<pid>` | Worker identity for leases |

`REMEDIATION_ALLOW_ISOLATED_JOB_VERIFICATION` is still read and forwarded for wire compatibility; it has no effect because the `isolated_job` level no longer exists.

## Service settings: execution backend and sandbox driver

| Setting | Values | Default | Notes |
| --- | --- | --- | --- |
| `REMEDIATION_EXECUTION_BACKEND` | `postgres`, `local` | `postgres` | Where executions, leases, and artifacts are stored. `local` is development only and logs a warning. |
| `REMEDIATION_LOCAL_STATE_DIR` or `REMEDIATION_DATA_DIR` | path | none | Required with `local`. The image creates `/var/lib/remediation` owned by uid 65532. |
| `SANDBOX_BROKER_MODE` | `http`, `inprocess` | `http` | `http` calls a separate broker over HTTPS with attestation. `inprocess` runs the broker inside the service: no transport boundary and no attestation, and the four `SANDBOX_BROKER_*` connection settings are not read. Development only. |
| `SANDBOX_DRIVER` | `kubernetes`, `local` | `kubernetes` for the broker, `local` for an in-process broker | Read by both brokers. `local` is refused when `DEPLOY_ENVIRONMENT`, `ENVIRONMENT`, or `NODE_ENV` is `production` or `prod`, and the API and worker check this at startup. Any other value is refused. |
| `SANDBOX_LOCAL_WORKSPACE_ROOT` | path | system temp | Parent directory for local check workspaces |
| `REMEDIATION_WORKER_INPROCESS` | `true`, `false` | `false` | Runs the durable worker loop in the FastAPI process instead of `python -m src.worker`. Development only. |
| `REMEDIATION_WORKER_POLL_SECONDS`, `REMEDIATION_WORKER_HEARTBEAT_SECONDS`, `REMEDIATION_WORKER_LEASE_SECONDS` | seconds | `2`, `15`, `90` | The lease is clamped to at least three heartbeats |

The `postgres` backend keeps workflow metadata, leases, checkpoints, and token and USD accounting in PostgreSQL (`REMEDIATION_DATABASE_URL`) and stores request, result, and checkpoint artifacts through a Google Cloud Storage client (`REMEDIATION_ARTIFACT_BUCKET`, `REMEDIATION_ARTIFACT_KMS_KEY`). No bucket is provisioned for it, so only the `local` backend is usable today. The `local` backend stores the same data in SQLite and content-addressed files with the same idempotency, lease, heartbeat, fencing, cancellation, and dead-letter semantics, but with no managed encryption, no cross-host coordination, and no retention controls.

The `local` driver runs each baseline and candidate check as a host subprocess in a fresh temporary directory, using the same trusted materializer and patch digest checks as the Kubernetes init container. The `kubernetes` driver and its settings are described in [contracts/sandbox-broker-v1.md](contracts/sandbox-broker-v1.md) and [infrastructure/remediation/README.md](../../infrastructure/remediation/README.md).

Model provider settings: `REPAIR_LLM_BASE_URL` (default `https://api.openai.com/v1`), `REPAIR_LLM_API_KEY`, `REPAIR_LLM_MODEL`, `REPAIR_LLM_TIMEOUT_SECONDS` (`90`), `REPAIR_LLM_MAX_OUTPUT_TOKENS` (`4096`). The provider must implement OpenAI-compatible chat completions with strict function tools. The request's `versions.repair_model` must equal `REPAIR_LLM_MODEL`, so there is no silent model fallback.

## Run locally

The root `docker-compose.yml` runs `remediation-service` (port 8002), `remediation-worker` (`python -m src.worker`), `sandbox-broker` (port 8003, plain HTTP, local driver), `api-worker`, and `otel-collector`, all with the `local` backend and the `local` driver. Every result it produces is `development_unverified`.

```sh
docker compose up --build api-service api-worker remediation-service remediation-worker sandbox-broker otel-collector
```

To exercise generation through the API, set in `.env`: `REMEDIATION_ENABLED=true`, `REMEDIATION_ALLOW_DEVELOPMENT_VERIFICATION=true`, `REMEDIATION_SANDBOX_IMAGE_DIGEST` (any `registry/image@sha256:<64 hex>`; the local driver does not use it), both token price variables, and the `REPAIR_LLM_*` provider settings for the model pass. Publishing stays off while `quality-release.json` is unverified.

To run the service directly, install `requirements-test.txt` (Python 3.12, and Node 22 for the local driver's checks), then:

```sh
export REMEDIATION_SERVICE_INTERNAL_SECRET='dev-secret'
export REMEDIATION_EXECUTION_BACKEND=local REMEDIATION_LOCAL_STATE_DIR=/tmp/remediation
export SANDBOX_BROKER_MODE=inprocess REMEDIATION_WORKER_INPROCESS=true
uvicorn src.main:app --host 127.0.0.1 --port 8002
```

Endpoints: `POST /v1/repair` (202, durable intake; `POST /v1/repair-stages` is an alias), `GET /v1/repair/{execution_id}`, `POST /v1/repair/{execution_id}/cancel`, and `GET /health`. The broker serves `POST /v1/verifications`, `DELETE /v1/verifications/{request_digest}`, and `GET /health`.

An end-to-end development run without the API:

```sh
python benchmarks/remediation/evaluate.py --suite seed --adapter engine-local
```

This runs the real engine in-process against the local backend and local driver with a scripted provider double, covering intake, grouping, retrieval, patch policy, sandbox execution, evidence validation, and batch assembly. It measures pipeline integrity, not repair quality. `--adapter engine` drives a running service over HTTP instead and needs `REMEDIATION_SERVICE_URL` (or `--engine-url`), `REMEDIATION_SERVICE_INTERNAL_SECRET`, and `--allow-network`. See [benchmarks/remediation/README.md](../../benchmarks/remediation/README.md).

## Tests

```sh
python -m pytest tests
```

The suite injects scripted provider and broker doubles. It proves bounds, contracts, Git identity, and fail-closed decisions, not model quality or real sandbox isolation. CI runs it in `.github/workflows/remediation.yml` together with the offline fixture gate and the Kubernetes render check.

## Telemetry

Tracing is configured only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (`OTEL_SERVICE_NAME` and `REMEDIATION_SERVICE_VERSION` are optional). Intake continues the caller's W3C trace context and persists `traceparent` on the execution row; the worker links its span to that context rather than reparenting. Spans cover `snapshot_bind`, `retrieval`, `agent_attempt`, `verification`, and `batch`.

Only an allowlist of attributes is exported (job id, stage, attempt, model, prompt and policy version, outcome, error category, token counts, cost estimate), and a redaction guard rejects values over 256 characters or matching a secret-like pattern. Source, prompts, completions, patches, and tool output never reach a span. An exporter setup failure downgrades to no-op tracing.

## Secret redaction

Model context passes through a run-scoped credential redactor. Complete snapshot files are scanned before retrieval; recognized key formats, credential-name literals and values, bearer and basic tokens, private-key blocks, and all URLs are replaced with `__MITIG8IT_REDACTED_SECRET__`. Line boundaries are preserved, and masked lines are rebound only to an exact matching range of the real snapshot during patch validation; a placeholder in replacement code or a model test is rejected. Malformed private-key blocks, ambiguous concatenated credentials, and marker collisions stop the run as `source_secret_redaction_failed`. This protects provider messages and checkpoints, not the stored request and result artifacts. Pattern redaction does not catch arbitrary obfuscation; repository owners must still remove and rotate committed credentials.

## Migrations

Apply with the migration role, in order: `migrations/0001_remediation_executions.sql`, `0002_remediation_trace_context.sql`, `0003_remediation_attempt_history.sql`. They apply to the `postgres` backend only.

## Limitations

- The `local` backend and `local` driver satisfy no isolation, durability, or retention requirement, and their results are `development_unverified`.
- A generated regression test is a test written for this snapshot. It shows the candidate changes the behavior the test names; it does not prove the repair is complete.
- The broker sends the snapshot to the sandbox as an inline Kubernetes Secret capped at 700 KB. Larger snapshots return `unsupported`.
- Cluster NetworkPolicy, gVisor, node limits, image signing, and workload identity are deployment responsibilities. `SANDBOX_NETWORK_POLICY_ATTESTED` and `SANDBOX_NODE_LIMITS_ATTESTED` are gates an operator sets after testing, not proof.
- The API control plane owns durable job fencing, idempotency, artifact retention, spend reservations, and cancellation. It must send a complete, non-truncated Git tree and must reject a response whose identities differ from what it sent.
- HMAC broker attestation assumes the service and broker share one trust domain.

## Components

| Path | Role |
| --- | --- |
| `src/main.py`, `src/worker.py` | HTTP intake and the durable worker loop |
| `src/engine.py` | One job: selection and skips, grouping, template pass, model pass, focused retry, splitting, combination, evidence |
| `src/families.py` | Families, languages, extension map, verification route, and harness assertions |
| `src/gates.py` | Static per-finding gates that abstain before any agent runs |
| `src/sites.py`, `src/proofs.py`, `src/templates.py` | Site derivation, service-written proofs, deterministic hunks |
| `src/grouping.py`, `src/splitting.py`, `src/batch.py` | Grouping by shared files, per-finding candidates, the combined batch |
| `src/patches.py`, `src/git_tree.py` | Patch validation, protected paths, syntax and name checks, Git tree OIDs |
| `src/retrieval/` | Snapshot validation and provenance-bound reads and searches |
| `src/agent/` | OpenAI-compatible provider adapter and the bounded tool loop |
| `src/verification/` | Check construction, broker evidence validation, static assertion |
| `src/sandbox/` | Broker client and app, Kubernetes and local drivers, materializer, both harnesses |
| `src/executions.py` | `postgres` and `local` execution backends |
| `src/telemetry.py` | OpenTelemetry spans with an attribute allowlist |
| `src/fixtures.py` | Builds a request from a `benchmarks/remediation` fixture; fabricates revision IDs and must never describe a real repository |
