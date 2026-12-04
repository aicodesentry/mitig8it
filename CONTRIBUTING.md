# Contributing

This guide is for anyone changing mitig8it. It covers the tools you need, how to run the tests and
benchmarks, what a new rule, fixture or repair family must include before it can be merged, and the
conventions for commits and pull requests. To run the full stack locally, see
[docs/getting-started/local-dev.md](docs/getting-started/local-dev.md). For how the system fits
together, see [docs/architecture/overview.md](docs/architecture/overview.md).

The short version: a rule needs a measurement, a fixture needs a proof, and a number needs a
document.

## Prerequisites

| Tool | Version | Why |
| --- | --- | --- |
| Python | 3.11 | Both Python services pin against it. `make deps` calls `python3.11`; override with `make PYTHON311=/path/to/python3.11 deps`. |
| Node | 22 LTS or later | The sandbox harness needs `module.stripTypeScriptTypes` and `registerHooks`. The exact version the service image uses is `ARG NODE_VERSION` in `services/remediation-service/Dockerfile`. |
| npm | Ships with Node | Every Node package is installed with `npm ci` from its lockfile. |
| Docker or Podman | Any recent version | Only for `docker compose` local development and for building the action image. Not needed for `make test` or `make bench`. Podman works in place of Docker for both; `podman compose` and `podman build` take the same arguments used here. |

Nothing else. No database, no cloud credentials and no model key is needed to run the tests or the
benchmarks: every suite that needs a database is a separate integration target, and every adapter
that would call a model is off by default and fails with the missing variable's name if you ask
for it.

## Running the tests

```sh
make deps
make test
```

`make deps` creates two virtualenvs under `.venv/` and runs `npm ci` in the frontend and the two
Node services. There are two virtualenvs because there cannot be one: the analysis service pins
semgrep 1.173.0, which requires `opentelemetry-api~=1.37.0`, and the remediation service pins
`opentelemetry-api==1.44.0`. CI installs them separately for the same reason.

`make test` runs the suites in this order and stops at the first failure: analysis service,
remediation service, api service, github service, frontend, action orchestrator, benchmark
harness. Each has its own target, so `make test-frontend` runs one of them.

Suites that need something `make test` does not provide, and that CI runs in their own jobs:

```sh
cd services/api-service && npm run test:integration:remediation   # needs a disposable _test database
cd services/api-service && npm run test:integration:access
cd services/api-service && npm run test:integration:lifecycle
cd services/api-service && npm run test:integration:purge
cd services/api-service && npm run test:integration:transport
cd services/api-service && npm run test:integration:runtime-role
cd services/github-service && npm run test:remediation
cd frontend && npm run test:remediation-browser                   # Playwright, fixtures only
node --test-reporter=tap services/remediation-service/tests/harness_spec.js
actionlint                                                        # lints the workflow files
```

## Running the benchmarks

```sh
make bench
```

It runs the rule quality gate, the tier 1 and tier 2 precision gates, and the remediation corpus
under the reference and engine-local adapters, and prints one table. The dated reference output for that
table, with a section on what each row does and does not mean, is in
[docs/validation/README.md](docs/validation/README.md). Compare against that, not against an
intuition about what a good number looks like.

The bigger measurements are not in `make bench`, because they download and analyse 23 third-party
repositories and replay 165 pull requests against the GitHub API. Their commands are in
`benchmarks/vulnerable-corpus/README.md` and `scripts/replay/README.md`.

One of them is a gate: `make recall-ratchet` scans the 23 corpus trees and fails if a labelled
vulnerability that was detected is no longer detected. CI runs it on pull requests that touch the
rules. If a rule change of yours gains or deliberately loses a label, run `make recall-baseline`
and commit `benchmarks/vulnerable-corpus/recall-baseline.json` with it.

## Adding a rule

A rule is not merged because its pattern looks right. It is merged with a measurement, and the
posting policy decides from that measurement whether it reaches a reviewer.

1. **Write it in this repository.** Do not copy from `opengrep-rules` or `semgrep-rules`. Both are
   excluded on licence grounds and the reading is recorded in
   [docs/legal/third-party-rules.md](docs/legal/third-party-rules.md). A rule taken from either
   cannot be merged, whatever it does.
2. **Put it where its tier lives.** Tier 1 regex rules are `SECURITY_RULES` in
   `services/analysis-service/src/security_rules.py`. Tier 2 AST rules are the YAML files in
   `services/analysis-service/src/opengrep_rules/`. A tier 2 rule must declare a canonical
   `internal_type` from `taxonomy.py` and must not pass its own check id;
   `tests/test_tier2_rule_metadata.py` fails it if it does. A rule in `template_coverage.yml` must
   carry `paths: include`, because the scanner reads those files in `generic` mode and a rule
   without an include reads every file in the batch.
3. **Measure it.** Run the rule over the vulnerable corpus, adjudicate its findings by hand, and
   record the count and the precision. The command is in `benchmarks/vulnerable-corpus/README.md`.
4. **Let the gates decide.** A finding posts only if its rule declares `posting: post` and its
   exact definition is in the publication allowlist (`src/publication-policy.json`). A new,
   changed or re-enabled rule gets into the allowlist only with the holdout evidence described in
   [benchmarks/rule-quality/README.md](benchmarks/rule-quality/README.md), checked by
   `make bench-rule-quality`. Until then, declare it `posting: quarantine` with a
   `posting_evidence` string: it still runs and is still counted, and nothing it produces reaches a
   reviewer. Write any measured precision into `precision_evidence`. `partition_by_posting_policy`
   in `main.py` is the one place that applies the gates; see
   [docs/services/analysis-service.md](docs/services/analysis-service.md).
5. **Add the cases.** Every finding you adjudicated true goes into
   `benchmarks/tier2-precision/cases.json` (or `tier1-precision` for a tier 1 rule) so the rule
   cannot stop matching silently, and every finding you adjudicated false goes in as a suppression
   case so it cannot start matching again.
6. **Write it down.** Add the measurement to the relevant document under `docs/validation/`, with
   the counts, the adjudicated sample and the decision. A rule whose precision is not written down
   anywhere cannot be reviewed.

## Adding a fixture

A fixture in `benchmarks/remediation/fixtures/` is a small repository with a known vulnerability
and a reviewed repair. Its shape is `fixture-schema.json`, and
`benchmarks/remediation/README.md` describes every fixture currently in the corpus.

1. Write the vulnerable `source` and the `reference_repair` beside it. If the repair touches more
   than one file, declare the extra files under `additional_units`, each with its own `source`,
   `reference_repair` and `finding`.
2. Give the finding a rule id and CWE the analysis service actually emits, from the OpenGrep rule
   packs or from `security_rules.py`. A fixture whose finding could never be produced measures
   nothing.
3. Write `verification_checks`: fixed argv the sandbox runs on both trees. A supported fixture's
   `exploit` check must exit non-zero on the vulnerable tree and zero on the repaired tree, and its
   `behavior` check must exit zero on both. Implement both modes in `tests/verify.js` or
   `tests/verify.py`.
4. If the correct outcome is an abstention, say so: a negative fixture passes by being refused, and
   a repair of it is a failure. Name the reason code you expect.
5. Run it under both adapters:

   ```sh
   .venv/remediation/bin/python benchmarks/remediation/evaluate.py --suite seed
   .venv/remediation/bin/python benchmarks/remediation/evaluate.py --suite seed --adapter engine-local
   ```

   `summary.unexpected_failures` must stay empty. If the fixture's reviewed repair is right and a
   defect in the engine stops the pipeline carrying it, record it in `known-failures.json` with the
   defect's file and line. That labels the failure; it does not turn it into a pass, and the case
   keeps counting against precision and coverage.

## Adding a repair family

A family is a class of vulnerability the engine can repair deterministically, with a generated
test that proves the repair. There are eight today. Seven are proven by a test in JavaScript and
Python: `sql_parameterization`, `command_arguments`, `path_containment`, `hardcoded_credential`,
`code_injection_eval`, `password_hashing` and `cookie_flags`. The eighth, `workflow_hardening`,
covers GitHub Actions workflows and is shown by static assertion instead, because no test can
show a workflow is secure.

1. Declare it in `services/remediation-service/src/families.py` and add it to
   `LANGUAGE_FAMILIES` for each language it supports. A family supported in one toolchain and
   not the other is normal.
2. Write the template that rewrites the sink, in `templates.py`, and the site model it needs in
   `sites.py`. A template that cannot name the sink must refuse with a reason code rather than
   guess; the refusal reasons are the useful output of this work, and
   `docs/validation/vulnerable-corpus-2026-09.md` is largely a record of where they land.
3. Write the proof generator: a test that fails on the vulnerable tree and passes on the repaired
   one. If no such test can exist, the correct answer is to refuse. A proof that cannot fail before
   the fix proves nothing after it.
4. Add fixtures for it in both languages, including at least one negative that must abstain.
5. Add the CWEs it covers to the rules that should carry it, and check
   `tests/test_tier2_rule_metadata.py` still passes: it fails a rule that declares a family its CWE
   does not produce.
6. Record the reach: how many findings in the corpus the template patches, how many the service
   writes a proof for, and how many verify end to end. The gap between those three is the honest
   part.

## How this repository is written

Most of the code here is written by AI agents working in parallel branches, at a rate no person
matches. `git shortlog -sn` shows the shape of it. You are not competing with that, and it is
better to know before you spend a weekend here than to work it out from the commit log afterwards.

What it means in practice:

- **An assignment is a lock.** While an issue is assigned to you, the files it names are not
  changed by an agent. If something else has to change them first, you get a comment on the issue
  saying so before it happens, rather than a merge conflict afterwards.
- **Claim it by commenting, and say how you mean to fix it.** Two or three sentences: the files
  you expect to change and the shape of the fix. You are assigned on that comment. The sketch is
  not a gate to pass, it is so a wrong approach costs you a comment instead of a weekend.
- **You get an answer on the approach within one working day.** If it is wrong, you are told what
  is wrong with it and what to do instead, on the issue, before you have written the code. An
  issue text says what done looks like; it does not always say the one way to get there, and the
  file it points you at is sometimes not the file that holds the answer.
- **An assignment lapses after ten days** with no commit and no comment, and the issue goes back on
  the board. That is not a judgement about you. It is so the next person can tell what is actually
  free.
- **A first pull request gets a reply from a person within one working day**, even when the reply
  is a question.

**Where a person is worth more than an agent here.** Adjudication is the work this project runs
on, and it is judgement rather than throughput: whether a finding is real, whether a refusal was
correct, whether a repair is one a reviewer would actually commit. Every precision number under
`docs/validation/` is only as good as the adjudication behind it, and the posting policy in
[Adding a rule](#adding-a-rule) spends those judgements directly. An agent can produce candidates
all day. Someone has to be right about them.

## Code style and pull requests

- Keep service boundaries intact. The API reaches the GitHub and analysis services only through
  their gRPC interfaces in `proto/`.
- JavaScript: 2-space indentation, camelCase for variables and functions, PascalCase for React
  components. Python: PEP 8, snake_case, type hints where practical. Environment variables are
  UPPER_SNAKE_CASE.
- Keep secrets out of git. Use the root `.env` locally; production secrets live in SSM Parameter
  Store.
- Add focused tests for changed behavior, especially request validation, orchestration, webhook
  handling and analysis rules.
- Fill in the pull request template: what changed, why, and how it was tested. Include
  screenshots for UI changes.

## Sign-off, and why there is no contributor licence agreement

Every commit needs a `Signed-off-by` line matching its author:

```sh
git commit -s -m "..."
```

That line is the [Developer Certificate of Origin](DCO), reproduced verbatim at the root of this
repository. It is a statement that you wrote the change or have the right to submit it. Nothing
more is asked: this project does not use a contributor licence agreement and will never ask you to
assign copyright. You keep the copyright in what you write, under the repository's Apache 2.0
licence. Most employers have already cleared sign-off for their engineers and have not cleared
assignment, which is the reason for the choice.

`.github/workflows/dco.yml` checks it on every pull request and, when a commit is missing the line,
prints the exact command to fix it.

## Conventions

- **No em-dashes.** Anywhere: code, comments, commit messages, documentation. Use a comma, a
  colon, or a full stop.
- **No AI attribution in commits.** No `Co-Authored-By` trailer naming a model, no "generated with"
  line. A commit is authored by the person who sent it.
- **Commit messages say why.** The subject line is what changed; the body is the reason it changed
  and what was measured. The existing history is the model.
- **Numbers carry a link.** A claim about precision, recall, coverage or reach belongs next to the
  document that measured it. If there is no such document, the claim is not ready.
- **State the limit.** Where something is development-grade, say development-grade. The verified
  line on a repair says "development sandbox" because that is what it is.

## Reporting a false positive

A rule that fires on correct code is a defect with an owner, and it is the single most useful
thing to report. Use the false positive issue form, which asks for the rule id, the snippet and
why it is wrong. That is exactly what the adjudication step needs, so a good report goes straight
into the measurement.

## Security

Do not open an issue for a vulnerability in mitig8it itself. [SECURITY.md](SECURITY.md) says where
to send it.
