# Releasing

This page covers releases of the mitig8it GitHub Action: what a version number promises, how a
release is cut with `.github/workflows/release.yml`, and what the owner has to do by hand. It is
for the maintainer cutting a release and for users deciding how to pin. The GitHub App has no
versioned releases; it is deployed from `main` by the `Deploy AWS` workflow
([deployment/aws.md](deployment/aws.md)).

## Current state

No release exists. No `v*` tag has been pushed, and `release.yml` has never run. Its gates and
ordering have tests (`action/tests/test_release.py`), and the first release is the first time this
procedure runs, which is why a dispatch defaults to a dry run.

A release is also blocked today by the quality gate. The release job runs
`python3 -m benchmarks.production_readiness` before it builds the image, and that check exits 2
until rules and repairs have the required evidence. The step runs in a dry run too, so a dry run
stops there as well. Run `make production-readiness` to see the reasons, and see
[production-readiness.md](production-readiness.md#the-quality-gate). `Deploy AWS` enforces the
same check.

## The versioning policy

Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html), applied to the things a
user's workflow file depends on and not to the review itself.

### Stable: a major bump, announced, with a migration note

- **The action's inputs.** Names, meanings and defaults: `github-token`, `fail-on`, `post-fixes`,
  `model-api-key`, `model-provider`, `model`, `max-files`. Removing or renaming one, or changing a
  default in a way that changes behaviour, is a major bump. `fail-on: none` staying the default is
  part of the promise: installing a security review must never break a merge on the day it is
  installed.
- **The action's outputs.** `findings`, `critical`, `high`, `fixes`, `conclusion`, and what each
  one means.
- **The `.mitig8it.yml` format.** The keys, the glob syntax, and the rule that an excluded path is
  dropped before any content is fetched. A file that works on 1.0.0 works on every 1.x.
- **The permissions the action requires**, and its refusal to run with `contents: write`.
- **The check run name**, `Mitig8it Security Review`, because a required status check is
  configured by name and renaming it would silently stop blocking.

### Not stable: any release may change these

- **The rule sets.** Rules are added, widened, narrowed and removed between patch releases.
- **Measured precision and recall.** These are measurements, not commitments. Every published
  figure names the run that produced it.
- **Which findings post.** Quarantined rules still run and are counted without reaching reviewers.
  New, changed and re-enabled rules need 100 reviewed holdout predictions and a two-sided 95%
  Wilson lower precision bound of at least 0.95 before they post. Frozen legacy exceptions keep
  existing behaviour but do not count as production evidence.
- **The wording of a comment, a review body or a check summary.** A patch release may rewrite any
  of it. A test that greps the review text will break, and that is not a breaking change.
- **Which repairs are attempted, and the verification level a fix reports.**
- **The contents of the image**: the scanner version, the Python and Node versions, the size.

So **a minor or patch release can change what your pull requests report**: more findings, fewer
findings, different wording. If that is not acceptable, pin a commit and upgrade deliberately.

## How a user pins

| Ref | What it promises | When to use it |
| --- | --- | --- |
| `@v1` | The newest 1.x. The stable surface above does not change under you | The documented default |
| `@v1.0.0` | One release, frozen, until you bump it by hand | You want to choose when rules change |
| `@<40-character sha>` | One commit. Nobody can move it, including us | You pin everything |

`@v1` is a tag, and its owner can move it: that is what moving `v1` on every 1.x release means. So
`cwe-1357.gha-third-party-action-unpinned`, this product's own rule, would flag `@v1` in your
workflow, and it is right to. The quickstart shows `@v1` because a reader can retype it, with a
comment saying how to get the stronger pin:

```sh
gh api repos/aicodesentry/mitig8it/commits/v1 --jq .sha
```

`@main` is not offered, and `action/tests/test_documented_refs.py` fails if a documented install
names a branch.

## Cutting a release

There are two paths. The dispatch is the recommended one (see
[why the release creates a commit](#why-the-release-creates-a-commit-of-its-own)).

### 1. Prepare, on a pull request

1. Move everything under `## [Unreleased]` in `CHANGELOG.md` into a new `## [X.Y.Z] - YYYY-MM-DD`
   section, dated the day you intend to release. The release refuses to run while the date reads
   `unreleased`.
2. Check the section is the topmost released one. The release refuses a version documented below a
   newer one, because then the tag and the notes disagree.
3. Merge to `main` and let CI go green. The release refuses a commit on which the `CI` or
   `Action image` workflow has not succeeded.

### 2. Dry run

Actions, Release, Run workflow, version `X.Y.Z`, **dry run checked** (the default).

Every gate runs, the image is built and tested, the SBOM is generated, and nothing is pushed. The
job summary lists what a real release would have done. Do this before the first real release and
after any change to the workflow.

### 3. Release

Either:

- **Dispatch** (recommended): the same form with **dry run unchecked**. No tag exists yet, so the
  workflow creates `vX.Y.Z` on the release commit and moves `vX`.
- **Tag push**: `git tag vX.Y.Z && git push origin vX.Y.Z`. The workflow runs and then
  **force-moves the tag you pushed** onto the release commit it created. Read the next section
  before using this path.

The release job pushes the image to `ghcr.io/aicodesentry/mitig8it-action`, attaches a provenance
attestation and an SPDX SBOM, writes the release commit, moves the tags, and creates the GitHub
release with the changelog section as its notes.

### 4. Afterwards, by hand

1. **Make the package public.** A new `ghcr.io` package is private. While it is private every
   user's pull fails and falls back to building from source: the review is identical, but the cold
   start is the one the release was meant to remove. Packages, `mitig8it-action`, Package settings,
   Change visibility, Public. Check with `docker logout ghcr.io && docker pull`.
2. **Verify the attestation** as a user would:
   `gh attestation verify oci://ghcr.io/aicodesentry/mitig8it-action:X.Y.Z --owner aicodesentry`.
3. **Read the release page.** The notes are the changelog section, so anything wrong there was
   wrong in the changelog.
4. **Time a cold run.** Install `@vX` on a fresh repository and read the job log. Until this is
   done, no cold-start number for a released ref exists, and none should be published.
5. Open the next `## [Unreleased]` section.

## Why the release creates a commit of its own

`uses: aicodesentry/mitig8it/action@v1` makes GitHub check this repository out at the tag and run
`action/action.yml` from it. For the action to pull its image by digest, the digest has to be in
the tree at that ref. The digest does not exist until the image is built, and the image is built
after the tag exists.

So the workflow builds and pushes the image, writes `action/released-image.env` on a new commit
whose parent is the commit being released, and points `vX.Y.Z` and `vX` at that commit. The release
commit is reachable from the tags only. `main` is left alone, so no workflow pushes to a protected
branch.

On the dispatch path there is no tag to move: the workflow creates it. On the tag-push path the tag
already exists and the workflow force-updates it within about a minute. Anyone who fetched
`vX.Y.Z` in between holds a different commit than the release. That is why the dispatch is
recommended.

## What `released-image.env` is for

On `main` its three values are empty, which is correct: an unreleased ref has no published image,
so the action builds from source. The release workflow fills the file in on the release commit.
[action/README.md](../action/README.md#where-the-image-comes-from) lists which refs pull and which
build, and the four conditions that must hold before a pull is attempted.

A test asserts the committed file stays empty on `main`, because a filled-in file on `main` plus a
tag on an older commit could make a released ref pull a stale image.

## The Marketplace answer

**`action/action.yml` cannot be listed on the GitHub Marketplace where it is.** The Marketplace
requires the action's metadata file at the root of the repository. A metadata file in a subfolder
works for `uses:` but is not listed.

### Installable without the Marketplace

`uses: aicodesentry/mitig8it/action@<ref>` works without a Marketplace listing. Once a release is
cut, `@v1` will pull a published, attested image. Nothing below blocks a release.

### Listed on the Marketplace: an owner decision

| Requirement | Status |
| --- | --- |
| The repository is public | Yes |
| `action.yml` at the repository root | **No.** It is at `action/action.yml` |
| A unique `name` in the metadata | `Mitig8it Security Review`. Uniqueness is checked at publish time; unknown until the draft is validated |
| `branding.icon` and `branding.color` | Yes: `shield`, `green` |
| A README describing the action | Yes: `action/README.md`, which would have to move with it |
| The owner has accepted the Marketplace Developer Agreement | Owner action |
| Two-factor authentication on the publishing account | Owner action |

Once the metadata is at a root, the owner opens it on GitHub, clicks **Draft a release**, ticks
**Publish this Action to the GitHub Marketplace**, resolves what the validator reports, chooses
categories, gives the version tag and a title, and publishes.

### What moving `action.yml` to the root would break

1. **`github.action_path` becomes the checkout root.** `action.yml` uses
   `${{ github.action_path }}/..` as the repository root; at the root that resolves to the parent
   of the checkout, so the build context, the cache-key hashing and `released-image.env` all point
   to the wrong place.
2. **`build-image.sh` derives the build context from its own location** (`SCRIPT_DIR/..`), and
   `test_action_definition.py` asserts that derivation.
3. **`uses: ./action` in `.github/workflows/mitig8it-self-review.yml` becomes `uses: ./`**, and a
   test asserts the current value.
4. **The install string changes** from `aicodesentry/mitig8it/action@v1` to
   `aicodesentry/mitig8it@v1` in every documented install and in the generated release notes.
   Every existing `/action@v1` pin breaks, so the move is itself a major bump.
5. **`action/README.md` is the listing's description** and would have to move to, or merge into,
   the root README, which also describes the App.
6. **`.github/workflows/action-build.yml` path filters** and every `working-directory: action` in
   CI change.
7. **A second metadata file at the root** of a repository that also holds services, a frontend and
   infrastructure suggests the repository is the action.

The alternative worth considering first: publish the action from its own small repository that
contains only `action.yml`, a README and a thin wrapper around the image this workflow publishes.
That keeps this repository's layout, keeps existing pins working, and gives the Marketplace its root
metadata file. It is a distribution decision for the owner, tracked in
[ROADMAP.md](../ROADMAP.md).
