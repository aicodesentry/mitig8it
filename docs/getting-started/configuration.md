# Repository configuration

This page is the reference for `.mitig8it.yml`, the optional file a repository uses to keep paths
out of a mitig8it review. It is for repository owners using either the GitHub App or the GitHub
Action. A repository without the file is reviewed in full.

The App and the Action parse the file the same way and match paths the same way. The parsers are
`services/api-service/src/services/repositoryConfig.js` (App) and
`action/orchestrator/repo_config.py` (Action).

## Keys

The file has one key, `exclude`: a list of glob patterns.

```yaml
exclude:
  - benchmarks/fixtures/**
  - vendor/**
  - docs/generated/*.md
```

An unknown top-level key is ignored rather than refused, so a file written for a newer version
still works. An empty file, or a file without `exclude`, excludes nothing.

## What exclusion does

An excluded path is never analysed. It is dropped from the changed-file list before any content is
fetched, so nothing downstream can produce a finding, an inline comment or a fix suggestion for it.
Exclusion is not suppression: there is no hidden finding to review later, because the file was
never scanned.

The check run summary states how many files were excluded, for example
`34 files excluded by .mitig8it.yml`.

Exclusion and the file cap interact differently in the two forms:

- **Action:** excluded files do not count towards the `max-files` input (default 200).
- **App:** the 200-file cap is applied to the pull request's files first, and exclusions are applied
  to the files that remain. An excluded file can therefore still take one of the 200 places.

### What to exclude

Code that is meant to be insecure, and code nobody in the repository can fix:

- security test fixtures and vulnerable-by-design corpora
- vendored dependencies and generated output not already covered by the built-in `dist/` and
  `node_modules` filters
- fixture data that is not source

Excluding application code does not make it safe. It makes it unreviewed.

## Glob syntax

Patterns match the whole repository-relative path with `/` separators. Matching is
case-sensitive.

| Pattern | Matches |
| --- | --- |
| `*` | any run of characters except `/` |
| `?` | exactly one character except `/` |
| `**` | zero or more whole path segments |
| `a/**` | `a` and everything under it |
| `**/vendor/**` | a `vendor` directory at any depth, including the root |
| `build` | the file or directory `build`, and everything under it |

A pattern with no wildcard names a file or a directory, so `build` also excludes `build/main.js`.
A leading `./` or `/` is ignored. Every other character is literal: `.` or `+` in a pattern matches
that character only. An empty pattern matches nothing.

The dialect is defined once, with test cases, in
[`contracts/repository-configuration-v1.json`](../../contracts/repository-configuration-v1.json).
Both parsers are tested against those cases: `services/api-service/tests/repositoryConfig.test.js`
and `action/tests/test_repository_config.py`.

## Limits

| Limit | Value |
| --- | --- |
| File size | 64,000 bytes |
| Patterns in `exclude` | 200 |
| Pattern length | 500 characters |

## When the file cannot be used

The file comes from the repository under review, so it is treated as untrusted input. It can only
remove files from the analysis: no key adds a file, changes how one is scanned, or changes what is
posted.

The file is refused when it is not valid YAML, is not a mapping, has an `exclude` that is not a
list of strings, or exceeds a limit above. The run then excludes nothing and reviews the whole pull
request. The Action reports the reason as a workflow annotation; the App writes it to its service
log.

## Example

This repository's own [`.mitig8it.yml`](../../.mitig8it.yml) excludes its deliberately vulnerable
benchmark corpora, the validation write-ups that quote them, and recorded API payloads used as test
fixtures.
