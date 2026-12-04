# Internal gRPC authentication

The API, GitHub service, and analysis service enforce the same shared-secret contract
over gRPC as over HTTP. Every application call carries exactly one `x-internal-secret`
metadata value. A missing or incorrect value returns `UNAUTHENTICATED` before GitHub
operations or analysis functions run. An unconfigured server returns `UNAVAILABLE`;
an unconfigured API client rejects before sending the request. Secrets must use printable
ASCII characters for gRPC metadata; the API rejects invalid values with a generic error
that does not include the credential. Secrets never enter the correlation context or
authentication error response.

| Boundary | API credential | Server credential |
|---|---|---|
| GitHub | `GITHUB_SERVICE_INTERNAL_SECRET` | `GITHUB_SERVICE_INTERNAL_SECRET` |
| Analysis | `ANALYSIS_SERVICE_INTERNAL_SECRET`, falling back to `GITHUB_SERVICE_INTERNAL_SECRET` | Same precedence |

In production on AWS the three services run as containers on one EC2 host and talk
plaintext gRPC over the private docker compose network (`github:8080`, `analysis:8080`).
The shared secret is the only application check on those calls. Only Caddy publishes ports on the host. Do not publish the gRPC ports or expose
the plaintext listeners on a public network.

Only `/grpc.health.v1.Health/Check` accepts requests without the application secret,
because the container health checks in `infrastructure/aws/host/docker-compose.yml`
cannot attach it. This probe reports process health; it does not prove that credentials
or GitHub/analysis dependencies work. The application `HealthCheck` methods require
authentication.

## Deployment, smoke, and rollback

The secrets live in SSM Parameter Store as SecureStrings:
`/mitig8it/prod/api/GITHUB_SERVICE_INTERNAL_SECRET`,
`/mitig8it/prod/api/ANALYSIS_SERVICE_INTERNAL_SECRET`,
`/mitig8it/prod/github/GITHUB_SERVICE_INTERNAL_SECRET` and
`/mitig8it/prod/analysis/ANALYSIS_SERVICE_INTERNAL_SECRET`.
`infrastructure/aws/set-secrets.sh` generates one value and writes it to all four.
`render-env.sh` copies them into each container's env file on every deploy. There is no
Actions-secret copy. See [the AWS deployment doc](../deployment/aws.md#secrets-in-ssm).

Every release deploys all three services from one commit, so client and servers never
run different versions for long. In compose the API waits for the GitHub and analysis
containers to be healthy before it starts. A rollback runs `deploy.sh` with an older
commit, which moves all three together.

The API's protected `GET /internal/dependencies` endpoint invokes each service's
authenticated application `HealthCheck`, so it proves the shared secret, gRPC transport,
and both deployed dependencies; the unauthenticated process probe alone does not. The
`Deploy AWS` workflow does not call it: its smoke is the public `/health`. Call it by
hand with the API's secret after a change to the secrets or transport.

Rotation requires every participant to change together, because each accepts one active
value. `bash infrastructure/aws/set-secrets.sh --only GITHUB_SERVICE_INTERNAL_SECRET`
generates a new value and writes it to all four parameters. Then redeploy so every env
file is rewritten.
Do not print the value or place it in shell history.

## Local verification

These tests use loopback gRPC listeners and mock the GitHub/analysis operations, so they
exercise the actual transport without needing production credentials or making GitHub
writes. They run as part of the existing CI test jobs.

```bash
cd services/api-service
npm test -- --runInBand tests/grpcInternalAuth.test.js tests/grpcMetadataToken.test.js
```

```bash
cd services/github-service
npm test -- --runInBand src/__tests__/grpcInternalAuth.test.js
```

```bash
cd services/analysis-service/src
python -m pip install -r requirements-test.txt
python -m pytest tests/test_grpc_internal_auth.py tests/test_grpc_contracts.py -q
```

Wire tests cover every application method, incorrect and duplicate credentials,
unconfigured secrets, analysis credential precedence/fallback, correlation metadata,
and the unauthenticated standard health probe. They establish application behavior;
the deployed secret values need the checks above.
