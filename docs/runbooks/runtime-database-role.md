# Runtime database role and tenant isolation

Production API and worker processes must log in directly with a dedicated, non-owning
PostgreSQL role. `runtimeDatabaseRole.js` verifies this before startup: `LOGIN`,
`NOINHERIT`, `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`,
`NOREPLICATION`, no parent-role memberships, and no database, schema, relation, or
function ownership. It also checks that the login cannot create schema objects,
truncate tables, write migration history, or execute application `SECURITY DEFINER`
functions. The twelve remediation tenant tables must have both RLS and `FORCE ROW
LEVEL SECURITY` enabled, with policies present. Invalid configuration stops startup.

The runtime role receives `CONNECT`, `USAGE` on `public`, application table
`SELECT/INSERT/UPDATE/DELETE`, and sequence `USAGE/SELECT`. `schema_migrations` is
read-only. The provisioner reruns after each deployment's migrations to grant access
to newly created application tables; it does not grant broad default privileges on
future objects. It revokes `CREATE ON SCHEMA public FROM PUBLIC`, which is necessary
for older PostgreSQL databases where every login could otherwise create objects.
Use a dedicated application database and review other clients before that revocation.

## One-time operator setup

No live database or cloud resource is changed by committing this implementation.
PostgreSQL is Neon, externally managed; no Terraform in this repository provisions the
database or its roles. The following steps need the Neon owner credential and write
access to SSM Parameter Store in the AWS account.

1. The migration credential is `/mitig8it/prod/api/DATABASE_MIGRATION_URL`. Its role
   must own the application schema and be able to create and manage the dedicated
   runtime role. Only `deploy.sh` reads it; `render-env.sh` keeps it out of the API's
   env file.
2. The runtime credential is `/mitig8it/prod/api/DATABASE_URL`, a login for the role
   `codesentry_runtime` on the same database. `infrastructure/aws/set-secrets.sh`
   creates both: it asks for the Neon owner connection string and builds the runtime
   URL with a generated 48-character password. To build it by hand instead, use a
   password of at least 32 characters, percent-encode special characters, and do not
   place credentials in command history, logs, checked-in files, or Terraform state.
3. Run `Deploy AWS`. `deploy.sh` migrates using the owner URL, runs
   `db:provision-runtime` with both URLs, runs `db:verify-runtime` with the runtime URL,
   and only then starts the API, which receives only the runtime URL. The provisioner
   creates the role with restricted attributes and records a management marker. Reruns
   update its password/grants; unsafe or unmarked existing roles are refused without
   silently stripping privileges or adopting an unrelated account.
4. The GitHub service gets no database credential in production. Its deployed gRPC
   operations do not query PostgreSQL; the optional local HTTP webhook adapter still
   uses the local database URL.
5. Verify API health, login, repository access, an analysis, and any enabled worker
   flow. Record the commit and successful live checks before declaring the cutover
   complete.

Provisioning commands expect `DATABASE_MIGRATION_URL` for administration and
`DATABASE_URL` for the restricted login. Only the provisioner receives both:

```bash
# Supply both URLs through the environment from an approved secret source.
DATABASE_URL="$DATABASE_MIGRATION_URL" npm run db:migrate
npm run db:provision-runtime
npm run db:verify-runtime
```

Production commands require certificate-verified TLS. Do not configure
`AUTO_MIGRATE=true` on a runtime process. Migrations continue to run through
`db:migrate` with the administrative credential, while startup and `db:verify` only
read the ledger. If a managed PostgreSQL provider adds privileged role memberships
automatically, use its supported SQL role-creation path; the verifier must pass before
rollout. Do not weaken startup verification to accommodate an elevated login.

Provisioning changes one managed role and its grants, and the public-schema CREATE
grant, in a transaction. It refuses invalid role identifiers, passwords shorter than
32 characters, existing unmanaged roles, role memberships, elevated attributes, and
ownership. Its CLI intentionally suppresses raw database error text because role
password statements may be present. Review administrative database statement/audit
logging policy before provisioning; no credential should be exposed in logs.

## Isolation coverage and limits

The application sets `app.tenant_id`, `app.user_id`, and `app.remediation_worker`
transaction-locally. Tests with a real restricted login populate every protected table
for two tenants and prove missing scope denies reads, tenant/user scope isolates rows,
cross-tenant writes and forged composite references fail, and pooled connections lose
scope after commit and rollback. They also prove runtime DDL, `TRUNCATE`, migration
history edits, role escalation, and `SET ROLE` to the administrator are denied. Setting
`row_security=off` causes protected queries to fail; it does not bypass the policies.

Worker scope intentionally accesses multiple installations for queue/reconciliation
work. The API and its in-process worker currently share one trusted application role;
custom PostgreSQL context settings are supplied by application code. These policies
guard application scoping errors, not compromise of an application that can set worker
context. Core tables such as `findings`, `repositories`, and `finding_outcomes` retain
their existing query-level authorization; this change does not claim RLS on them.

Run against disposable loopback databases ending in `_test`; each suite recreates
`public` and provisions/removes a uniquely named runtime role. Never point these tests
at a shared database. The input URL must have role-management/schema privileges.

```bash
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/mitig8it_runtime_role_test npm run test:integration:runtime-role
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/mitig8it_remediation_test npm run test:integration:remediation
```

The remediation integration suite also runs its complete workflow under a restricted
login. Synthetic release evidence is enabled only in memory for that test process;
the committed release-evidence gate remains unchanged. Both suites run in CI.

## Recovery

If verification fails, `deploy.sh` stops before `docker compose up`, so the previous
containers keep running. Inspect the role's attributes, memberships, ownership, grants,
RLS flags, and credential target with an administrator. A missing SSM value or failed
provision step stops the deployment the same way. Restore the intended least-privilege
grants and rerun the deployment. Do not restore service by granting `BYPASSRLS` or
disabling RLS.

Password rotation changes new connections immediately, while existing pooled sessions
remain authenticated. Each deploy reruns `db:provision-runtime`, which sets the role's
password to the one in `DATABASE_URL`, and then starts the stack with it. To rotate,
write a new runtime URL to `/mitig8it/prod/api/DATABASE_URL` and redeploy; rotating
only the database password outside a deploy breaks the API's reconnections.
