# Rollback runbook

A deploy went out and it is worse than what it replaced. This is what to do about it.

Nothing in this runbook has been exercised against the deployed services. Every command here is
read from the workflow, the Terraform or the code that it undoes, and the places where the
repository cannot answer the question are written down as open questions at the end rather than
filled in with a plausible-looking command.
[docs/production-readiness.md](../production-readiness.md) carries "Runbooks exercised" as an open
item for exactly this reason.

Two things are worth knowing before anything else, because they shape every procedure below.

**Nothing is staged.** Production is one EC2 host running docker compose (see
[the AWS deployment doc](../deployment/aws.md)). `infrastructure/aws/host/deploy.sh` pulls the new
images, runs migrations, then runs `docker compose up -d`, which replaces the running containers in
place. It then waits up to 300 seconds for every container to report healthy. If one does not, the
script exits non-zero and the deploy job goes red, but the new containers stay up: there is no
candidate, no traffic split and no automatic return to the previous release. The frontend is the
same: the `Deploy AWS` workflow uploads it to S3 and invalidates CloudFront only after the backend is
healthy, and a bad frontend is live the moment the invalidation finishes.

**Rolling back the code does not roll back the schema.** `deploy.sh` runs production migrations
before it starts the new containers, the migration runner is forward-only, and no down migration
exists anywhere in this repository. Section 5 is about that and is the longest section here for a
reason.

## Who is woken up

Nobody. No alerting is deployed on AWS. `infrastructure/aws/terraform/` creates no CloudWatch alarm,
no metric filter and no SNS topic. Nothing scrapes `/metrics`.

`.github/CODEOWNERS` makes `@nebullii` the reviewer of everything, and of `/.github/workflows/` and
`/infrastructure/` specifically. Treat that as the answer to "whose decision is this" and see the
open questions for what is still missing.

## 1. Do I know I need to roll back?

### What no alert watches

Everything. With no alerting deployed, a bad release is found by one of the signals below or by
somebody using the product. Being explicit about this, because waiting for a page that cannot arrive
is the worst way to spend an incident.

**Nothing exercises the published action image after a release** either.
`.github/workflows/mitig8it-self-review.yml` runs `uses: ./action`, which builds from source, so the
self-review does not pull what a user pulls. The post-release check is the manual cold run in step 4
of [docs/releasing.md](../releasing.md#4-afterwards-by-hand).

### The signals that exist

- **A red `Deploy AWS` run.** The `deploy-backend` job prints the stdout and stderr of `deploy.sh`.
  A failure before `starting the stack` (ECR login, missing SSM parameter, image pull, migrations,
  runtime-role checks) means the old containers are still running. A failure in the health wait
  (`not healthy after 300s: ...`) means the new containers are up and unhealthy, and the old ones
  are gone. A failed smoke of `https://<AWS_API_HOST>/health` also comes after the new containers
  started. The frontend job runs only after the backend passes, and its smoke curls `/health`, `/`
  and `/dashboard` through CloudFront after the new files are already live.
- **The container logs.** Every container logs to CloudWatch Logs, group `/mitig8it/prod`, one
  stream per service (`api`, `github`, `analysis`, `caddy`). Retention is 7 days.

  ```sh
  aws logs tail /mitig8it/prod --region us-east-2 --log-stream-names api --since 30m --follow
  ```

- **The container state on the host.** Open a shell with
  `aws ssm start-session --target <instance_id> --region us-east-2`, then:

  ```sh
  cd /opt/mitig8it
  docker compose --env-file host.env --env-file release.env ps
  cat release.env      # IMAGE_TAG is the commit that is running
  ```

- **The API refusing to start.** In production `AUTO_MIGRATE` is `false`, so
  `src/services/schemaBootstrap.js` refuses to boot with `Pending database migrations: ...` rather
  than mutating the schema. Compose restarts it (`restart: unless-stopped`) and it never becomes
  healthy.

## 2. Which deploy was it?

Every release deploys all four backend images and the frontend from one commit, so the question is
which commit, not which component. Each image is tagged with the full 40-character commit SHA, in
`219244752688.dkr.ecr.us-east-2.amazonaws.com/mitig8it/<service>`. `release.env` on the host names
the tag that is running. The `Deploy AWS` run history in GitHub Actions lists the commit each run
deployed.

ECR keeps only the last 5 images per repository, so only the last 5 releases can be rolled back to
without rebuilding. List what is there:

```sh
aws ecr describe-images --region us-east-2 --repository-name mitig8it/api-service \
  --query 'reverse(sort_by(imageDetails,&imagePushedAt))[].[imageTags[0],imagePushedAt]' \
  --output table
```

## 3. Roll the backend back

Run `deploy.sh` on the host with the previous good commit's full SHA. It does the same steps as a
normal deploy, with the older images:

```sh
GOOD_SHA=<full sha of the last good release>

aws ssm send-command --region us-east-2 \
  --instance-ids <instance_id> \
  --document-name AWS-RunShellScript \
  --comment "mitig8it rollback ${GOOD_SHA:0:12}" \
  --parameters "commands=[\"/opt/mitig8it/deploy.sh ${GOOD_SHA}\"]" \
  --query 'Command.CommandId' --output text

aws ssm get-command-invocation --region us-east-2 \
  --command-id <command id> --instance-id <instance_id>
```

Or open a Session Manager shell and run `/opt/mitig8it/deploy.sh <GOOD_SHA>` there.

Then verify with the same check the workflow makes:

```sh
curl -sfS https://api.mitig8it.com/health
```

The github and analysis services serve gRPC only. `deploy.sh` succeeding means compose reported
every one of them healthy through their gRPC health checks.

If the good commit is no longer in ECR, run `Deploy AWS` from `main` with `ref` set to that commit.
It rebuilds the images and needs a successful CI run for that commit, which it already had.

### What a backend rollback does not undo

- **`main`.** The bad commit is still there. Section 7.
- **The host files.** `deploy.sh`, `docker-compose.yml`, `Caddyfile` and `render-env.sh` in
  `/opt/mitig8it/` are the ones the bad release uploaded. Running `deploy.sh` by hand does not sync
  them from S3. If the bad change was in `infrastructure/aws/host/`, redeploy the good commit through
  the workflow instead, which uploads that commit's host files first.
- **The secret values.** `render-env.sh` reads the current SSM values on every deploy, including a
  rollback. If the bad change included a new SSM value, put the old value back before rolling back.
- **The schema.** Section 5.

## 4. Roll the frontend back

The S3 bucket is not versioned, so there is no earlier copy to restore. Roll the frontend back by
running `Deploy AWS` from `main` with `ref` set to the last good commit. That rebuilds and redeploys
the backend too, from the same commit, before it touches the frontend, so it is a full rollback to
that commit, including whatever section 5 says about the schema.

Roll back in the reverse of the deploy order when you have the choice: the workflow deploys the
backend first and the frontend last, so the frontend never calls an API older than itself.

## 5. The hard case: a migration already ran

### What the mechanism is, and what it is not

`services/api-service/migrations/` holds sequential SQL files, `0001_initial_schema.sql` through
`0028_analysis_run_delivery_correlation.sql`. `src/services/migrationRunner.js` sorts them by
filename, skips the ones already recorded in `schema_migrations`, and applies each remaining file
in its own transaction under a Postgres advisory lock, recording the filename and a SHA-256 of the
file's contents. `infrastructure/aws/host/deploy.sh` runs it against production (`running database
migrations`) from the release image, after the images are pulled and before `docker compose up`.

There is no down migration, no `.down.sql`, no `revert` command and no rollback path in the runner.
`npm run db:migrate` applies, `npm run db:verify` reports pending, and that is the whole interface.
The handoff note in
[docs/history/HARDENING-HANDOFF.md](../history/HARDENING-HANDOFF.md) says the same thing in one
line: "Schema deletion/downgrade is not supplied."

Two properties of the runner matter during an incident:

- **Rolling the code back does not confuse the runner.** It iterates the files present in the image
  and ignores `schema_migrations` rows that have no file, so an older image sees nothing pending and
  boots. An API image one migration behind the schema starts normally; whether it *works* is a
  question about the SQL, not about the runner.
- **Never edit or delete an applied migration file.** The checksum is compared on every run and a
  changed file fails the next deploy with `Migration checksum mismatch for <file>`. A correction is
  always a new file with the next number.

`services/api-service/migrations/` is currently owned by an outside contributor's issue and was
read, not modified, for this runbook.

### Did the bad deploy include a migration?

Three ways, cheapest first.

The deploy log. The migration step prints exactly what it applied:

```
{"level":"info","msg":"Database migrations complete","applied":["0028_analysis_run_delivery_correlation.sql"]}
```

It appears in the `deploy.sh` output that the `Deploy AWS` job prints. An empty `applied` array means
the deploy changed no schema, and section 3 is the whole rollback.

The database:

```sh
psql "$DATABASE_URL" -c \
  "SELECT version, applied_at FROM schema_migrations ORDER BY applied_at DESC LIMIT 5;"
```

The commits, if you know the last good sha:

```sh
git diff --name-only <last-good-sha> <bad-sha> -- services/api-service/migrations/
```

### Then read the SQL, because the answer depends on it

An additive migration (a new table, a new column that is nullable or has a default, a new index, a
loosened constraint) leaves the old code working: it does not know about the new object and does
not need to. A migration that drops or renames something the old code reads, or adds a constraint
the old code violates, does not.

Across the 28 files in this repository the only statement that removes anything is in
`0020_automatic_remediation_jobs.sql`:

```sql
ALTER TABLE remediation_jobs ALTER COLUMN created_by DROP NOT NULL;
```

which is a loosening, so older code that always supplied `created_by` keeps working. The check that
produced that claim, so you can repeat it on whatever the tree holds when you read this:

```sh
grep -rniE 'drop (table|column)|alter column .* type|drop not null|rename' \
  services/api-service/migrations/
```

That is a statement about the files, not a promise about the next one. Read the migration in the
bad deploy yourself.

### The options, in the order to consider them

**A. Roll the code back and leave the schema forward.** Usually correct, and it is the only option
that is fast. The new objects sit unused until the fixed deploy needs them. Do this when the
migration is additive and the damage is in the application code.

One thing to check even here. The `remediation_jobs` and `analysis_runs` rows written by the bad
code are still there. Nothing in the
schema undoes them, and [remediation.md](remediation.md) is the runbook for the ones that reached
GitHub.

**B. Forward-fix instead of rolling back.** When the migration is not reversible, and one that
dropped or rewrote a column is not, this is the honest answer rather than a fallback. Write the fix
as a new commit on `main`, let CI pass, and run `Deploy AWS` for it. The recovery for an
irreversible migration is always a new migration, never an undo.

**C. Write a new forward migration that relaxes what the last one tightened.** For the specific
case where the new schema rejects writes the old code makes, for example a `NOT NULL` column with
no default or a new `CHECK`. A new file (`0029_...`) that drops the constraint restores the old
code's ability to write while leaving the data alone. It is still a forward migration and still
gets a number, a review and a test. Do not reach for it to "undo" a dropped column: the column's
data is gone and recreating it empty is a different failure.

**D. Point-in-time restore of the database, as a last resort.** The database is Neon Postgres.
The only mention of a restore anywhere in this repository is one line of
[docs/deployment/p0-rollout.md](../deployment/p0-rollout.md), "Take a full Neon/Postgres backup or
point-in-time restore bookmark before any mutation", and
[docs/production-readiness.md](../production-readiness.md) carries "Database backup and restore
drill: restore to a point in time exercised once and documented" as **open**, with no evidence. So:
no procedure has been written and no restore has ever been performed here.

What is certain without a drill is the cost. A restore to before the migration discards every row
written since that point, and this database is the only copy of the findings, the analysis run
history, the remediation jobs and the append-only outcome records. There is no second store to
reconcile against. Treat a restore as a decision about losing data, taken by the owner, and never
as a rollback step. Consider it only when the migration corrupted data and options A to C cannot
get to a correct state.

Note also that no deploy takes a backup. The migration step runs straight against production; the
readiness review from 2026-08-14 flagged "no backup, no `--no-traffic` canary, and no rollback
step". The AWS deploy has no canary either.

### The special case: the deploy failed at the migration step

Migrations run before `docker compose up`, so a failure there means the new containers were never
started and the old ones are still serving. The schema, though, may have
moved: each file commits in its own transaction, so the files before the failing one are applied and
the failing one is not.

1. Read the `applied` array in the step's error output, or query `schema_migrations`, to see where
   it stopped.
2. The running containers are the old code. Decide whether it tolerates the partly-applied schema, by
   reading the applied files and nothing else.
3. Fix forward. Do not re-run the deploy hoping the same SQL behaves differently, and do not edit
   the failing file if any part of it committed, because the checksum is then already recorded.

## 6. Roll the published action back

The action is distributed differently from everything else: the image lives on `ghcr.io` and
`action/released-image.env` on the release commit names it by digest. `uses:
aicodesentry/mitig8it/action@v1` checks the repository out at the `v1` tag, and the four conditions
in `action/action.yml` decide whether to pull that digest or build from source. Condition 4 is that
a tag ref agrees with the version the file names, and `v1` satisfies it for any `1.x`.

So the lever is the tag.

```sh
git fetch --tags --force
git rev-parse v1 v1.0.1 v1.0.0          # where the tags point now

# Point v1 back at the previous release commit, which already carries its own digest.
git tag --force v1 <previous release commit sha>
git push --force origin refs/tags/v1
```

Everybody pinned `@v1` pulls the previous digest on their next run, with nothing to do at their end.
This is the whole rollback, and it is why `@v1` is the documented default in
[docs/releasing.md](../releasing.md#how-a-user-pins).

What it does not reach:

- **Anybody pinned `@v1.0.1`, or to the 40-character sha of the bad release commit, keeps running
  the bad image.** No tag move changes that. It is the pin working as advertised.
- **Deleting the image from `ghcr.io`, or making the package private, does not help them.** A pull
  that fails is not fatal in `action/action.yml`: it warns and builds the image from source at that
  ref, which is the same bad code, just slower. The behaviour is identical; only the cold start
  changes.
- **Deleting the `v1.0.1` tag or its GitHub release is worse than the bad release.** Their checkout
  of the ref fails, so the step fails, so a job that was getting a bad review now gets a broken
  workflow. If you do it anyway, it is a decision to break those users on purpose and it belongs in
  the release notes.

There is no yank. The only real fix for a version pin is a new version and telling people: a fix
commit on `main`, a new `## [X.Y.Z]` section in `CHANGELOG.md` with a real date, and a release.
Note two constraints from `.github/workflows/release.yml` while you do it:

- It refuses a commit whose `action/released-image.env` already records a digest, so you cannot
  re-release the bad commit. A forward fix is a fresh commit on `main`, which is the intended path.
- It force-moves `v<major>` on every release. A `v1` you moved back by hand is moved forward again
  by the next release, so the fix release must be the thing `v1` lands on.

The attestation and the SBOM stay attached to the bad version. That is correct: they record what was
built, and the record should not change because the build turned out to be wrong.

## 7. After the rollback

### Revert on main, or it comes back

A rollback changes the host and nothing else. `main` still holds the bad commit, and the next
`Deploy AWS` run from `main` deploys it again along with whatever came after it. That can be days
later and by somebody who has no idea this incident happened. Open the revert as an ordinary pull
request, let CI pass on it, and say in the message which commit was rolled back and why.

There is no staging environment, so the next production deploy is the first place the fix runs.

### What to record, and where

There is no incident log in this repository, so this is a list of the places that already exist and
expect to be updated. The open questions below say what is missing.

| What | Where | Why there |
| --- | --- | --- |
| The revert itself, and which commit was rolled back | The revert pull request body | It is the only record a future reader of `git log` will find |
| Anything user-visible that shipped and was withdrawn | `CHANGELOG.md`, under `## [Unreleased]` | Users read it, and a withdrawn change is a change |
| A number you measured during the incident, latency, failure ratio, queue depth | [observability.md](observability.md), in "What to measure after the next deploy" | That section exists because none of those numbers has been measured against the deployed service. An incident is a measurement |
| An alert that would have caught it | [docs/production-readiness.md](../production-readiness.md) | No alerting is deployed on AWS, so each incident is evidence for which alert to build first |
| The fact that this runbook was used, and what was wrong with it | [docs/production-readiness.md](../production-readiness.md), the "Runbooks exercised" row | It is open specifically because nothing here has been exercised |
| A migration that could not be rolled back and what was done instead | A note in the new forward migration's own SQL comment, and the revert pull request | The next person to read that file needs to know why it exists |

Follow the repository's own conventions when you write any of it: a number carries a link to
whatever measured it, and where something is untested, say untested.
[CONTRIBUTING.md](../../CONTRIBUTING.md) has both rules.

## Open questions

Written down rather than guessed, because a runbook with an invented command in it is worse than a
runbook with a gap.

1. **Who should receive a page, and through what?** No alerting is deployed on AWS. Choosing a
   CloudWatch alarm, an SNS topic and a person to send it to is still open.
2. **Which human accounts can run `aws ssm send-command` on the host?** The workflow authenticates as
   the `mitig8it-github-deploy` role through GitHub OIDC. Nothing records whether the person woken
   up can run section 3 from their own laptop. That is the difference between this document and a
   rollback.
3. **What is the Neon plan's point-in-time restore window?** Not recorded anywhere. Until somebody
   checks, option D in section 5 has an unknown reach as well as an untested procedure.
4. **Is 5 images enough?** ECR keeps the last 5 per repository. A rollback further back than that
   needs a rebuild through `Deploy AWS`, which takes longer and needs the commit's CI run to still be
   found by `gh run list`.
5. **Where does an incident get written up?** `docs/history/` holds dated review documents and is
   the closest existing convention, but nothing says that is the place, and no incident has been
   written up yet.
