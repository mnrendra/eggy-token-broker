# Eggy Token Broker

Exchange a GitHub Actions OIDC token for a short-lived, repository-scoped GitHub App installation token. The App's private key stays on the broker and is never placed in a workflow or repository secret.

## How it works

1. Install the [GitHub App](https://github.com/marketplace/eggy-token-app) on the repositories that need brokered access.
2. Add a policy file to each repository's default branch.
3. A permitted GitHub Actions workflow requests an OIDC token and sends it to the broker.
4. The broker verifies the token, checks the current repository policy, and returns an installation token limited to that repository and the policy's permissions.

The broker uses GitHub's `job_workflow_ref` OIDC claim. Request the token from a **reusable workflow in the same repository** so the workflow, branch, and repository can be matched against the policy.

## Quick start

### 1. Add a repository policy

Create `.github/gh-token-policy.json` on the repository's default branch:

```json
{
  "policies": [
    {
      "workflow": "release.yml",
      "branch": "main",
      "events": ["push"],
      "permissions": {
        "contents": "read",
        "pull_requests": "write"
      }
    }
  ]
}
```

Each rule matches the reusable workflow filename, branch, and GitHub Actions event exactly. A policy must contain 1–20 rules and be no larger than 16 KiB.

Allowed permissions are `contents`, `pull_requests`, `issues`, `actions`, and `metadata`. `metadata` supports `read` only. The broker will not grant permissions beyond this allowlist or the permissions granted to the App installation.

### 2. Request a token from a reusable workflow

Add these Actions variables in the repository:

- `EGGY_BROKER_URL`: the broker's base URL, without `/api/token`
- `EGGY_BROKER_AUDIENCE`: the audience configured by the broker operator

The audience must exactly match the broker's `OIDC_AUDIENCE`. Add a reusable workflow such as `.github/workflows/release.yml`:

```yaml
name: Release

on:
  workflow_call:

jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - name: Setup Eggy GitHub App Token
        uses: mnrendra/eggy-token-setup@v1
        with:
          broker-url: ${{ vars.EGGY_BROKER_URL }}
          audience: ${{ vars.EGGY_BROKER_AUDIENCE }}
```

Call the reusable workflow from a regular workflow:

```yaml
jobs:
  release:
    uses: ./.github/workflows/release.yml
    permissions:
      id-token: write
```

The action requests the OIDC token, exchanges it with the broker, masks the installation token, and makes it available to subsequent steps as `GH_TOKEN`. Keep `id-token: write` on the calling job. Do not print either token.

## Token API

`POST /api/token` accepts the OIDC token in the `Authorization: Bearer <token>` header and does not require a request body.

Successful responses contain:

```json
{
  "token": "ghs_...",
  "expires_at": "<ISO-8601 timestamp>",
  "repository": "owner/repository",
  "permissions": {
    "contents": "read"
  }
}
```

The broker fetches and checks the policy on every token request, so policy changes apply to new requests immediately. Tokens already issued remain valid until their `expires_at`; revoke them through GitHub if immediate invalidation is required.

Common error statuses include `401` for a missing, invalid, expired, or replayed OIDC token; `403` for a blocked repository or policy denial; `422` when the App installation lacks requested permissions; and `429` when a rate limit is exceeded.

`GET /api/health` reports whether required configuration variables are present. It does not verify connectivity to GitHub or Redis.

## Configuration for broker operators

Set these required variables in the deployment environment:

| Variable | Description |
| --- | --- |
| `GITHUB_APP_ID` | GitHub App ID |
| `GITHUB_APP_PRIVATE_KEY_BASE64` or `GITHUB_APP_PRIVATE_KEY` | App private key; Base64 is convenient for environment variables |
| `OIDC_AUDIENCE` | Exact audience requested by GitHub Actions |
| `UPSTASH_REDIS_REST_URL` | Upstash Redis REST URL |
| `UPSTASH_REDIS_REST_TOKEN` | Upstash Redis REST token |

Redis provides replay protection, rate limiting, blocklists, and installation-ID caching. Optional settings include `BLOCKED_REPO_IDS`, `BLOCKED_OWNER_IDS`, `RATE_LIMIT_PER_MINUTE` (default `10`), `OWNER_RATE_LIMIT_PER_MINUTE` (default `20`), and `GLOBAL_RATE_LIMIT_PER_MINUTE` (default `200`). Rate-limit overrides must be positive integers.

## Local development

Prerequisites: **Node.js 22+**, **pnpm**, and **Vercel CLI**.

```sh
pnpm install
cp .env.example .env.local
# Fill in the required values; use OIDC_AUDIENCE=http://localhost:3000 locally.
pnpm typecheck
pnpm test
pnpm serve
```

The local server listens on port `3000`. Check its configuration status with `pnpm check:health`. Deploy with `pnpm deploy:preview` or `pnpm deploy:prod`.

## License

[MIT](./LICENSE)
