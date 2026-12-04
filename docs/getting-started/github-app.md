# Create the GitHub App

This page is for operators and contributors who need their own GitHub App: the production App, or
a development App for testing webhooks locally. It lists the permissions, the webhook events and
the variables the services need. Users who only want reviews should install the hosted App or use
the [GitHub Action](github-action.md) instead.

## Permissions

Repository permissions:

- Contents: Read
- Pull requests: Read and write
- Checks: Read and write
- Metadata: Read

mitig8it never needs write access to repository contents. Contents read lets the analysis and the
repair sandbox read the changed files. A verified fix is posted as a suggestion block under its
finding comment, which needs only pull request write. The developer applies it with GitHub's own
**Commit suggestion** button, under their own identity.

## Webhook events

Subscribe to:

- Pull request
- Pull request review
- Pull request review thread: resolving or unresolving the App's own thread is how a reviewer
  accepts or reopens a finding. Without this event those decisions are not recorded.
- Pull request review comment: a reply of `not an issue`, `false positive` or `/mitig8it dismiss`
  under a finding dismisses it. Without this event those replies are not seen.
- Push
- Installation
- Installation repositories

The review thread and review comment events feed the outcome log described in
[finding outcomes](../architecture/finding-outcomes.md). An installation without them
under-reports its dismiss rate.

## Webhook URL

- Production: `https://api.mitig8it.com/webhooks/github`
- Local development: `https://<your-tunnel>/webhooks/github` (see
  [local-dev.md](local-dev.md#test-with-real-github-webhooks))

Use the same value for the App's webhook secret and for `GITHUB_WEBHOOK_SECRET`.

## Variables

The API and GitHub service need:

- `GITHUB_APP_ID`
- `GITHUB_APP_PRIVATE_KEY`
- `GITHUB_WEBHOOK_SECRET`
- `GITHUB_APP_SLUG`

Dashboard sign-in also needs the OAuth App values `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`.
Locally these go in `.env` ([environment.md](environment.md)). In production they are SSM
parameters ([aws.md](../deployment/aws.md)).

## Install the App

Install the App on the target repositories or organization. Then open the dashboard onboarding page
(`/app/onboarding`), or call `POST /api/installations/sync`, to load the installation and its
repositories.

## Reduce Contents to read-only on an existing App

An App created with Contents: Read and write should be reduced once:

1. Open the App's permission settings:
   `https://github.com/settings/apps/<app-slug>/permissions` (for an organization-owned App,
   `https://github.com/organizations/<org>/settings/apps/<app-slug>/permissions`).
2. Set Repository permissions > Contents to **Read-only**. Leave the others unchanged.
3. Save.

GitHub's documentation on editing App permissions says that a change which only removes or reduces
permissions is applied without the installer having to accept it. If an installation does show the
change as pending, it keeps the wider permission until it accepts. mitig8it does not use contents
write, so a pending installation behaves the same. `installation` webhooks with action
`new_permissions_accepted` report acceptances.
