# frontend

This page describes the mitig8it web frontend (`frontend/`): the public site and the signed-in dashboard. It is for contributors who change pages or the API client. It covers the stack, how the frontend reaches the API, its routes, its one environment variable, and how to run, test and ship it.

## Stack

React 19, React Router, Vite, Tailwind CSS, Axios and Lucide icons. Tests use Vitest and Testing Library.

## How it reaches the API

The frontend talks only to the api-service. All calls go through the Axios client in `src/services/api.js`, which:

- sends the `__session` cookie (`withCredentials: true`); there is no token in local storage;
- adds `X-CSRF-Protection: 1` to every request, which the API requires on unsafe requests that carry the cookie;
- on most `401` responses while on a `/dashboard` or `/app` page, clears private caches and sends the user to `/`.

API groups: `authAPI`, `installationAPI`, `repositoryAPI`, `remediationAPI`, `findingAPI`, `suppressionAPI`, `reportsAPI` and `analysisAPI`.

Sign-in is a full-page redirect to `/auth/github` on the API. See [user authentication](../flows/user-authentication.html).

## Environment

| Variable | Purpose |
|---|---|
| `VITE_API_URL` | API base URL, read at build time. When empty, the browser calls the API on its own origin, except on `localhost` or `127.0.0.1`, where it falls back to `http://localhost:3000`. |

In production `VITE_API_URL` is empty: CloudFront serves the frontend at `https://www.mitig8it.com` and routes `/api/*`, `/auth/*` and `/health` to the API, so the session cookie stays first-party.

## Routes

Public: `/`, `/auth/callback`, `/examples`, `/benchmarks`, `/security`, `/about`, `/privacy`, `/terms`. `/customers` redirects to `/examples`.

Dashboard (signed in), under `/dashboard`: `home`, `onboarding`, `repositories`, `repositories/:repositoryId`, `pull-requests/:pullRequestId/findings`, `findings/:findingId`, `suppressions`, `reports` and `settings`. The old `analysis`, `subscription`, `support` and `profile` paths redirect to `/dashboard/home`. `/app/*` redirects to `/dashboard`, and any unknown path to `/`.

Routes are defined in `src/App.jsx`. Pages live in `src/pages/`, shared components in `src/components/` (primitives in `src/components/ui/`), and the auth, onboarding and theme providers in `src/contexts/`.

## Run locally

From the repository root, `docker compose up` starts the frontend at `http://localhost:5173` with the rest of the stack. See [local development](../getting-started/local-dev.md).

To run it on its own against an API on `localhost:3000`:

```bash
cd frontend
npm install
npm run dev
```

## Test

```bash
cd frontend
npm run lint
npm test             # Vitest, single run
npm run test:watch
npm run build        # production build into dist/
```

## Deploy

The `frontend` job of the `Deploy AWS` workflow (`.github/workflows/deploy-aws.yml`) builds with `VITE_API_URL` empty, uploads `dist/` to S3, and invalidates CloudFront. It runs only after the backend deploy passes its health check. See [AWS deployment](../deployment/aws.md).
