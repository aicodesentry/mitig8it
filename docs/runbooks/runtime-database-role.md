# Runtime database role and tenant isolation

This runbook describes the restricted PostgreSQL login the api-service runs with in production, how a deploy provisions and checks it, how to rotate its password, and what to do when verification fails. It is for operators and for contributors who add tables or change database access.

## What the runtime role is

Production API and worker processes log in directly as a dedicated, non-owning role, `codesentry_runtime`. Before startup, `src/services/runtimeDatabaseRole.js` verifies that the login is `LOGIN`, `NOINHERIT`, `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE` and `NOREPLICATION`, has no parent-role memberships, and owns no database, schema, relation or function. It also checks that the login cannot create schema objects, truncate tables, write migration history, or execute application `SECURITY DEFINER` functions. The twelve remediation tenant tables (`TENANT_TABLES` in that file) must have row-level security enabled and forced, with policies present. Any failure stops startup.

The role gets `CONNECT`, `USAGE` on `public`, `SELECT`, `INSERT`, `UPDATE` and `DELETE` on application tables, and `USAGE` and `SELECT` on sequences. `schema_migrations` is read-only. There are no default privileges on future objects: the provisioner reruns after each deploy's migrations and grants access to new tables. It also revokes `CREATE ON SCHEMA public FROM PUBLIC`, so use a dedicated application database.

PostgreSQL runs on Neon. No Terraform in this repository manages the database or its roles.

## Credentials

| SSM parameter | Contents | Used by |
|---|---|---|
| `/mitig8it/prod/api/DATABASE_MIGRATION_URL` | Neon owner connection string. The role must own the schema and be able to create and manage roles. | `deploy.sh` only. `render-env.sh` keeps it out of the API env file. |
| `/mitig8it/prod/api/DATABASE_URL` | `codesentry_runtime` login on the same database, with a generated 48-character password. | The running API. |

`bash infrastructure/aws/set-secrets.sh` creates both: it asks for the Neon owner connection string and builds the runtime URL. github-service gets no database credential in production; its gRPC operations do not query PostgreSQL.

## What a deploy does

`infrastructure/aws/host/deploy.sh` runs these steps from the release image, in order, before starting the stack:

```bash
DATABASE_URL="$DATABASE_MIGRATION_URL" npm run db:migrate   # owner credential
npm run db:provision-runtime                                 # both URLs
npm run db:verify-runtime                                    # runtime URL only
```

Then `docker compose up` starts the API with only the runtime URL. The provisioner creates the role with restricted attributes and a management marker. On later runs it updates the password and grants. It refuses invalid role names, passwords shorter than 32 characters, existing roles without the marker, role memberships, elevated attributes and ownership, rather than stripping privileges or adopting an unrelated account. It changes the role, its grants and the public-schema grant in one transaction. Its CLI hides raw database error text, because role password statements may be in it.

In production these commands require certificate-verified TLS. The API refuses `AUTO_MIGRATE=true` in production; startup and `db:verify` only read the migration ledger. If a managed provider adds privileged role memberships automatically, create the role through its supported SQL path. Never weaken startup verification to accept an elevated login.

## Rotate the runtime password

```bash
bash infrastructure/aws/set-secrets.sh --only DATABASE_URL
```

This asks for the Neon owner connection string again and writes a new runtime URL with a new password. Then run the `Deploy AWS` workflow: `db:provision-runtime` sets the role's password to the one in `DATABASE_URL` and the stack restarts with it. Changing the password in Neon outside a deploy breaks the API's new connections.

## When verification fails

If migration, provisioning or verification fails, or an SSM value is missing, `deploy.sh` exits before `docker compose up` and the previous containers keep running. With the owner credential, inspect the role's attributes, memberships, ownership, grants, RLS flags and the host in the URL. Restore the least-privilege grants and redeploy. Never restore service by granting `BYPASSRLS` or disabling RLS.

## Isolation coverage and limits

The application sets `app.tenant_id`, `app.user_id` and `app.remediation_worker` per transaction. Tests with a real restricted login fill every protected table for two tenants and show that missing scope denies reads, tenant and user scope isolate rows, cross-tenant writes and forged references fail, and pooled connections lose scope after commit and rollback. They also show that DDL, `TRUNCATE`, migration history edits, role escalation and `SET ROLE` to the administrator are denied. Setting `row_security=off` makes protected queries fail; it does not bypass the policies.

Limits:

- Worker scope reads across installations for queue and reconciliation work. The API and its worker share one application role, and application code sets the context. RLS guards against scoping bugs, not against a compromised application that can set worker context.
- Core tables such as `findings`, `repositories` and `finding_outcomes` do not have RLS. They rely on query-level authorization.

## Run the tests

Use disposable loopback databases whose names end in `_test`. Each suite recreates `public` and creates and removes a uniquely named runtime role, so never point them at a shared database. The URL needs role-management and schema privileges.

```bash
cd services/api-service
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/mitig8it_runtime_role_test npm run test:integration:runtime-role
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/mitig8it_remediation_test npm run test:integration:remediation
```

The remediation suite runs its whole workflow under a restricted login. Both suites run in CI.
