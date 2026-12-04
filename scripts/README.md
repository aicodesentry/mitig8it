# Scripts

This page lists the helper scripts in `scripts/`: local setup, health checks, benchmark and release
tooling, database maintenance, and the real-repository replay harness. It is for contributors and
operators, and marks which scripts are safe to run and which change data or act on GitHub.

## Local development and checks

These read state and change nothing outside your machine.

| Script | What it does |
| --- | --- |
| `setup-local-dev.sh` | Creates the root `.env` from `.env.example` and checks the required tools are installed. |
| `validate-env.sh` | Checks that an env file (default: root `.env`) has every required variable set. |
| `health-check.sh` | Calls `/health` on the local api, github and analysis services once. |
| `monitor-services.sh` | Repeats the same health checks every 30 seconds. |
| `test-grpc-connection.js` | Opens gRPC connections to github-service (`localhost:50051`) and analysis-service (`localhost:50052`). |
| `test-databases.js` | Tests the PostgreSQL and Redis connections. |
| `e2e-happy-path.sh` | Health checks, the metrics endpoint, an analysis smoke call and an API auth check against a running local stack (api on port 3000, analysis HTTP app on port 8001). |
| `install-git-hooks.sh` | Points Git at `.githooks/`, whose pre-push hook blocks direct pushes to `main` and `master`. |
| `p0-verification.sql` | Read-only queries that count plaintext tokens, shared installations and repositories without access rows. |

## Benchmarks and release

| Script | What it does |
| --- | --- |
| `bench-summary.py` | Prints the one summary table at the end of `make bench`. See [benchmarks/README.md](../benchmarks/README.md). |
| `release-changelog.py` | Checks a version's changelog entry (`check`) and prints its release notes (`notes`). Used by the release workflow. |
| [`replay/`](replay/README.md) | The real-repository replay harness and the recall ratchet. |

## Acts on GitHub

| Script | What it does |
| --- | --- |
| `live-suggestion-validation.sh` | Clones `TARGET_REPO`, pushes a branch, opens a pull request and polls for mitig8it's review. Use only on a test repository you own, and delete the branch afterwards. |

## Database maintenance and admin

These change data. Run them only after a database backup, against a database you have confirmed
is the intended one.

| Script | What it does |
| --- | --- |
| `migrate-encrypt-tokens.js` | One-time migration that encrypts plaintext GitHub tokens in the `users` table. Needs `ENCRYPTION_KEY` and `DATABASE_URL`. |
| `backfill-repository-access.js` | One-time backfill of repository access rows. Refuses to run without `CONFIRM_REPOSITORY_ACCESS_BACKFILL=true`. |
| `cleanup-orphans.sql` | Deletes orphaned rows. Refuses to run unless the session sets `mitig8it.allow_destructive_maintenance = 'true'` (command at the top of the file). |
| `init-databases.sh` | Applies `infrastructure/docker/postgres/init.sql` to `DATABASE_URL`. Admin-only. |

## Rules for every script

- Never commit live credentials, database URLs, access tokens or key files.
- Pass sensitive values through environment variables. Production secrets live in SSM Parameter
  Store, not in this repository (see [docs/deployment/aws.md](../docs/deployment/aws.md)).
- Treat `cleanup-*`, `backfill-*` and `init-*` scripts as production-impacting until reviewed.
- Do not paste GitHub or OAuth tokens into shell history, docs or terminal transcripts.
