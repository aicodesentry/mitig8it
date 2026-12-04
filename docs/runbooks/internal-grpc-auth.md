# Internal gRPC authentication

This runbook describes how the api-service authenticates its calls to github-service and analysis-service, how to check that it works in production, and how to rotate the shared secret. It is for operators and for contributors who change the internal clients or servers.

## The contract

gRPC is the only internal transport. The api-service calls github-service and analysis-service over plaintext gRPC on the private docker compose network. The shared secret is the only application check on those calls, so the gRPC ports must never be published: on the AWS host only Caddy publishes ports (80 and 443).

| Boundary | Production target | Client secret (api-service) | Server secret |
|---|---|---|---|
| github-service | `github:8080` | `GITHUB_SERVICE_INTERNAL_SECRET` | `GITHUB_SERVICE_INTERNAL_SECRET` |
| analysis-service | `analysis:8080` | `ANALYSIS_SERVICE_INTERNAL_SECRET`, falling back to `GITHUB_SERVICE_INTERNAL_SECRET` | Same precedence |

Rules every client and server follows:

- Every application call carries exactly one `x-internal-secret` metadata value.
- A missing, wrong or duplicated value returns `UNAUTHENTICATED` before any GitHub operation or analysis runs. Servers compare in constant time.
- A server with no secret configured returns `UNAVAILABLE` for every application call. A client with no secret refuses to send.
- The secret must be printable ASCII. The api-service rejects other values with a generic error that does not include the value. The secret never enters logs, the correlation context or error responses.
- Only the standard `/grpc.health.v1.Health/Check` probe works without the secret, because the container health checks in `infrastructure/aws/host/docker-compose.yml` cannot attach it. It shows that the process is up, not that the secret matches. The application `HealthCheck` RPCs require the secret.

## Where the secret lives

In production the value is stored as SSM SecureStrings, one copy per service:

- `/mitig8it/prod/api/GITHUB_SERVICE_INTERNAL_SECRET`
- `/mitig8it/prod/api/ANALYSIS_SERVICE_INTERNAL_SECRET`
- `/mitig8it/prod/github/GITHUB_SERVICE_INTERNAL_SECRET`
- `/mitig8it/prod/analysis/ANALYSIS_SERVICE_INTERNAL_SECRET`

`infrastructure/aws/set-secrets.sh` generates one value and writes it to all four. On every deploy `render-env.sh` copies them into each container's env file. See [Secrets in SSM](../deployment/aws.md#secrets-in-ssm).

Every release deploys all three services from one commit, and the API waits for the github and analysis containers to be healthy before it starts.

## Verify in production

The public smoke check in the `Deploy AWS` workflow calls `/health`, which does not exercise internal auth. To check the secret and both dependencies, call the API's `GET /internal/dependencies`. It invokes the authenticated `HealthCheck` RPC on both services and returns `200` with `{"status":"ok", "checks":{"analysis":"ok","github":"ok"}}` only if both answer.

Open a shell on the host (`aws ssm start-session --target <instance_id> --region us-east-2`) and run the request from inside the API container, so the secret never appears on the command line or in shell history:

```bash
cd /opt/mitig8it
sudo docker compose --env-file host.env --env-file release.env exec api \
  sh -c 'wget -qO- --header "x-internal-secret: $GITHUB_SERVICE_INTERNAL_SECRET" http://127.0.0.1:3000/internal/dependencies'
```

A `503` (wget prints an error) means at least one dependency failed. Check the `api` log stream in CloudWatch for the gRPC status: `UNAUTHENTICATED` means the copies of the secret differ, `UNAVAILABLE` means a server has no secret or is down.

Run this after any secret rotation or change to the internal clients or servers.

## Rotate the secret

Each server accepts one value at a time, so all four copies must change together, followed by one deploy:

1. Generate and store a new value in all four parameters:

   ```bash
   bash infrastructure/aws/set-secrets.sh --only GITHUB_SERVICE_INTERNAL_SECRET
   ```

   `--only` with either internal secret name rewrites the whole group, because the four parameters share one value.
2. Redeploy: run the `Deploy AWS` workflow on `main`. `render-env.sh` rewrites every env file and compose recreates the containers.
3. Verify with `/internal/dependencies` as above.

The running containers keep the old value until the deploy recreates them, so nothing changes between steps 1 and 2. Do not print the value or put it in shell history.

## Test locally

These tests start loopback gRPC servers with mocked GitHub and analysis operations. They need no production credentials and run in CI.

```bash
cd services/api-service
npm test -- --runInBand tests/grpcInternalAuth.test.js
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

They cover every application method, wrong and duplicated secrets, unconfigured secrets, the analysis secret fallback, correlation metadata, and the open standard health probe. They prove the code's behaviour; the deployed values need the production check above.
