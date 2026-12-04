# GitHub Action

This guide shows how to add the mitig8it GitHub Action to a repository, what you see on a pull
request once it runs, and how the Action differs from the GitHub App. It is for repository owners
choosing how to run mitig8it. Every input, output and behaviour is documented in the
[Action reference](../../action/README.md).

mitig8it runs in two forms. The GitHub App reviews pull requests from mitig8it's servers and
keeps history behind a dashboard ([GitHub App setup](github-app.md)). The GitHub Action runs the
same review inside your own runner and keeps nothing.

## Install

Add a workflow file, for example `.github/workflows/security-review.yml`:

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

The three permissions are the whole grant. The action refuses to start if the token has
`contents: write`. No `v1` release has been cut yet; see [releasing](../releasing.md) for the
release status and what each kind of ref promises.

To keep paths such as test fixtures or vendored code out of the review, add a `.mitig8it.yml`
([repository configuration](configuration.md)).

## What you see on a pull request

- A check run named `Mitig8it Security Review`, whose summary states the version that ran and how
  many files were analysed, read as a patch only, excluded or skipped.
- One review per run, with an inline comment on each finding on a changed line. Findings on lines
  the pull request did not change are listed in the review body.
- Under a finding the engine can repair, a GitHub suggestion block and a line saying how the fix
  was verified. Nothing is committed until someone clicks **Commit suggestion**.

By default the check never fails the job (`fail-on: none`). Re-running on the same commit updates
the existing comments instead of adding new ones.

## Model key

Without a model key nothing leaves the runner, and only deterministic template fixes are
produced. With `model-api-key` set, redacted snippets around each finding go to the model provider
you name, for triage and for the repair agent. Details: [What leaves the
runner](../../action/README.md#what-leaves-the-runner).

## Action or App

| | Action | GitHub App |
| --- | --- | --- |
| Where it runs | Your runner, with the workflow's token | mitig8it's servers, with the App's installation token |
| What it keeps | Nothing; state ends with the job | Findings, runs and history in a database |
| Dashboard | None | Findings, trends and per-repository history |
| Suppressions and baselines | None; every run reviews the pull request fresh | Stored per repository |
| Fix suggestions | Template fixes, plus the repair agent with a model key; verified in a development sandbox | None in production today: remediation is switched off until an isolated sandbox exists |
| Version shown on the review | The Action release, for example `v1.0.0` | No version; the footer carries the run id |
| Large pull requests | Refused above `max-files` (default 200) | The first 200 files in path order are reviewed, with a limitation line |

Without a database the Action has no suppressions, so a finding you decided not to act on is
reported again on the next pull request that touches those lines.

## Next steps

- [Action reference](../../action/README.md): inputs, outputs, permissions, image and packaging.
- [Repository configuration](configuration.md): the `.mitig8it.yml` format.
- [Releasing](../releasing.md): versioning policy and pinning.
