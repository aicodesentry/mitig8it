# mitig8it GitHub Action reference

This is the reference for the mitig8it GitHub Action: how to install it, the permissions it needs,
its inputs and outputs, what it sends where, how fixes and re-runs behave, where its image comes
from, and how to work on it. It is for users configuring the Action and for contributors changing
it. For a short introduction, and how the Action compares with the GitHub App, see
[docs/getting-started/github-action.md](../docs/getting-started/github-action.md).

The Action reviews a pull request for exploitable code and posts a fix under each finding it can
repair. It runs in your own runner with your workflow's own token. Nothing leaves the runner unless
you give it a model key.

## Install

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

To remove it, delete the file.

No `v1` release has been cut yet ([docs/releasing.md](../docs/releasing.md)). The install names a
release tag rather than `@main` because this product's own rule,
`cwe-1357.gha-third-party-action-unpinned`, flags a third-party action referenced by a branch. A
commit sha is the strongest pin. What each kind of ref promises is in
[docs/releasing.md](../docs/releasing.md#how-a-user-pins).

## Permissions

| Permission | What it is for |
| --- | --- |
| `contents: read` | Read the files the pull request changed, at the head commit |
| `pull-requests: write` | Post the review and the inline finding comments |
| `checks: write` | Post the `Mitig8it Security Review` check run |

The action **refuses to start if the token has `contents: write`**. Fixes are posted as GitHub
suggestion blocks, which become commits only when a person clicks **Commit suggestion**, so the
action never needs to write to your branch, and the refusal makes that a property of the setup.

If another job in the same workflow needs `contents: write`, give that job its own `permissions`
block and keep the workflow-level default read-only.

The default token is `${{ github.token }}`: scoped to this repository, issued for this job, and
expired when the job ends. There is no app to install and no organisation-wide grant.

## What leaves the runner

By default, nothing. The scanner, its rules, the repair engine and the publisher are in the image.
The only host contacted is the GitHub API, and the only thing sent is the review.

If you set `model-api-key`, redacted code snippets around each finding are sent to the model
provider you name, for tier 3 triage and for the repair agent. Without the key, tier 3 is off and
the repair engine gets a provider that abstains, so only the deterministic template repairs run.
The review summary says which of the two happened on every run.

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `github-token` | `${{ github.token }}` | The token the review posts with |
| `fail-on` | `none` | Which findings fail the job: `none`, `high` or `critical` |
| `post-fixes` | `true` | Attach fix suggestions under findings |
| `model-api-key` | empty | Enables tier 3 triage and the repair agent |
| `model-provider` | OpenAI | Base URL of an OpenAI-compatible API, used only with a key |
| `model` | `gpt-4o-mini` for the repair agent | Model name, used only with a key |
| `max-files` | `200` | Refuse a pull request that changes more files than this, rather than review part of it |

`fail-on` defaults to `none` so that adding the action never breaks a merge on the day you add it.
With `none` the check concludes neutral when there is something to report and success when there
is not. Raise it once you have seen what it reports on your code.

## Outputs

| Output | Meaning |
| --- | --- |
| `findings` | Total findings reported, including the informational ones in test code |
| `critical` | Critical findings |
| `high` | High findings |
| `fixes` | Fix suggestions attached |
| `conclusion` | The check run conclusion: `success`, `neutral` or `failure` |

## Excluding paths

A `.mitig8it.yml` at the repository root keeps paths out of the review:

```yaml
exclude:
  - benchmarks/fixtures/**
  - vendor/**
```

An excluded path is dropped before any content is fetched, so no finding, comment or fix can come
from it, and it does not count towards `max-files`. Syntax, limits and error handling:
[docs/getting-started/configuration.md](../docs/getting-started/configuration.md).

## What the check summary reports

Every run states four numbers, so a directory with no finding is never ambiguous:

> 10 files analysed, 2 read as a patch only (the scanner has no deep rules for those file types),
> 1 excluded by .mitig8it.yml, 1 skipped as build output or a vendored dependency.

**Analysed** files are read whole by the tier 2 scanner. **Read as a patch only** covers the rest
of the change, such as a workflow file, a README or a lockfile: the tier 1 regex rules still read
their diff, but no language-aware rule ran on them.

## Fixes

A fix whose change is one contiguous region of one file is posted as a GitHub suggestion block
under the finding, with a line stating what was verified. For an executed check:

> Verified: regression test failed on the original code and passed with this change (development
> sandbox).

The engine writes a regression test for the finding, runs it against the original code to confirm
it fails, applies the repair, and runs it again to confirm it passes. In the action this happens
in the container as ordinary subprocesses, with no network, kernel or filesystem isolation, so the
level is `development_unverified` and the comment says "development sandbox".

Workflow fixes use a static assertion instead: the rule that flagged the line no longer matches
the patched file, and nothing else in the file changed. No code is executed, and the comment says
so.

A fix that changes more than one region gets a suggestion for the region on the finding's line and
a separate comment for each other region the pull request touches; an added import outside the
diff becomes a note. A fix that changes several files, or a region the pull request does not
touch, is shown as a diff with one line saying why it cannot be a suggestion.

Supported repair families, from `LANGUAGE_FAMILIES` in
`services/remediation-service/src/families.py`:

- JavaScript and Python: `sql_parameterization`, `command_arguments`, `path_containment`,
  `hardcoded_credential`, `code_injection_eval`, `password_hashing`, `cookie_flags`.
- GitHub Actions workflows: `workflow_hardening` (static assertion).

A finding outside those families is reported without a fix.

## Which version produced a review

The check run summary opens with the version and the last line of the review body repeats it:

> Mitig8it v1.0.0 found 3 findings outside test code (1 critical, 2 high, 0 medium, 0 low).

A ref that is not a release says so: `unreleased (main, built from source)`, or
`unreleased (local checkout, built from source)` for `uses: ./action`. A released ref whose image
pull failed says `v1.0.0 (built from source, not the released image)`. The string is composed once
by `version_identity` in `orchestrator/run.py`. The job summary also carries the image digest.

## Reviews and re-runs

Each run submits one GitHub review: the summary body and every new inline comment together, with
one COMMENT event. A finding on a line the pull request did not change cannot have an inline
comment, so it is listed in the review body under **Findings on lines this pull request did not
change**, with severity, rule, path, line and a permalink to the reviewed commit.

Every comment carries a marker. A second run on the same head edits its own earlier comments
instead of posting new ones, and makes no write when nothing changed. Pushing a new commit produces
a review of that commit.

When a finding goes away, the action resolves its thread if the token may, and otherwise deletes
its own comment (a minimized thread still counts as unresolved and would block a repository that
requires resolved conversations). A comment that carried a published fix is kept and rewritten to
say the fix was applied. Each run logs one line with what it saw and did:

> Review threads: 8 seen, 8 with our marker, 0 resolved, 1 retired, 1 marked fixed, 0 kept for a
> published fix, 0 failed.

## Where the image comes from

A released ref pulls the image the release workflow published. Every other ref builds it.

| Ref | What happens first |
| --- | --- |
| `@v1`, `@v1.0.0`, `@<sha>` on `aicodesentry/mitig8it` | `docker pull ghcr.io/aicodesentry/mitig8it-action:<version>@sha256:<digest>` |
| `@main` or any other branch | The image is built from source, with the layer cache |
| A fork's ref | The image is built from the fork's source |
| `uses: ./action` | The image is built from your checkout |
| A released ref whose pull fails | A warning, then the image is built from source |

The version and digest come from `action/released-image.env` at the ref, which the release
workflow writes on the commit it tags. The pull uses `name:tag@sha256:...`, so the daemon verifies
the digest. The published image is used only when all four hold:

1. The action came from `aicodesentry/mitig8it`.
2. The ref is a release tag or a full commit sha.
3. `released-image.env` names a version, an image and a digest.
4. A tag ref agrees with the version in the file, so `v1` cannot pull a 2.x image.

The run log says which condition failed when it builds instead. On `main` the file's values are
empty, so `main` always builds.

**The cold start of a released ref is unmeasured**, because no release has run. The September 2026
trial measured the source build at 85 to 111 seconds cold and 36 to 65 seconds warm for a 745 MB
image ([docs/validation/action-trial-2026-09.md](../docs/validation/action-trial-2026-09.md)). A
pull replaces that build; nobody has timed the pull on a GitHub runner.

## How it is packaged

This is a composite action, not a container action. The image bundles the analysis, remediation
and github services, which live beside the action, so it must be built with the **repository
root** as the Docker context. GitHub builds a container action with the action directory as the
context, so the action builds the image itself, from `${{ github.action_path }}/..`. That path is
the repository root both for `uses: ./action` and for a remote
`uses: aicodesentry/mitig8it/action@<ref>`.

The action and CI build through the same script, `action/build-image.sh`. A layer cache keyed on
the Dockerfile, the pinned Python requirements and the github-service lockfile is restored with
`actions/cache`, so an ordinary source change replays only the `COPY` layers. The build step prints
`Image built in Ns.` and the image size on every run.

Caching needs a buildx `docker-container` builder, because the default `docker` driver fails with
`Cache export is not supported for the docker driver`. The script creates one on demand and keeps
`--load` so the image lands in the local daemon. Without buildx, a builder, or a cache directory,
it falls back to a plain `docker build` and says why.

## Working on the action

```sh
cd action
pip install pytest httpx pyyaml
pytest tests -q

# From the repository root: the build context is the root.
cd .. && docker build --file action/Dockerfile --tag mitig8it-action:dev .
```

Tests that need the scanner or the repair engine skip when those are not installed and run inside
the image in CI. Node is needed for the tests that run the publisher or compare a port against its
Node original, and it must be the major the image pins (`test_node_runtime.py` checks).

Tests marked `repo_definition` read workflow files and service requirement lists, which the image
does not carry, so the in-image run excludes them:

```sh
pytest tests -q -m "not repo_definition"   # inside the image
pytest tests -q                            # on the host
```

Tests that guard against specific regressions:

- `test_node_parity.py` reads the Node sources the scope rules were ported from and fails when
  `orchestrator/pr_scope.py` drifts from them.
- `test_inline_fix_parity.py` runs the api-service's suggestion geometry in Node and its Python
  port in `orchestrator/inline_fixes.py` over the same inputs and compares them.
- `test_action_definition.py` checks that the action stays composite, that every `COPY` source in
  the Dockerfile exists relative to the repository root, and that the workflows parse.
- `test_released_image.py` runs the pull-or-build decision from `action.yml` as shell against
  fabricated `released-image.env` files.
- `test_documented_refs.py` fails on any documented install whose ref is not a release tag or a
  full commit sha.
- `test_version_identity.py` covers the version line in the orchestrator and the publisher.

Lint the workflows the way CI does:

```sh
actionlint
```
