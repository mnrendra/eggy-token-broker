# Eggy Token Broker

Exchange a GitHub Actions OIDC token for a short-lived, repository-scoped GitHub App installation token. The App's private key stays on the broker and is never placed in a workflow or repository secret.

Hosted instance: `https://eggy-token-broker.vercel.app` (client action: [`mnrendra/eggy-token-setup`](https://github.com/mnrendra/eggy-token-setup)).

## How it works

1. Install the [GitHub App](https://github.com/apps/eggy-token-broker) on the repositories that need brokered access.
2. Add a policy file to each repository's default branch.
3. A permitted GitHub Actions job requests an OIDC token and sends it to the broker.
4. The broker verifies the token (issuer, audience, signature, age, replay), reads the current policy from the default branch, and returns an installation token limited to that single repository (by immutable repository ID) and the policy's permissions.

The broker matches the `job_workflow_ref` OIDC claim, i.e. the workflow file that actually defines the job. This works for regular workflows and for reusable workflows **in the same repository**. Reusable workflows hosted in another repository never match.

## Quick start

### 1. Add a repository policy

Create `.github/eggy-token-policy.json` on the repository's default branch:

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

Each rule matches the workflow filename, branch, and GitHub Actions event exactly. The first rule matching all three wins, so the same workflow/branch may appear in several rules with different events and permissions. A policy must contain 1–20 rules and be no larger than 16 KiB.

Allowed permissions are `contents`, `pull_requests`, `issues`, `actions`, and `metadata`. `metadata` supports `read` only. The broker will not grant permissions beyond this allowlist or the permissions granted to the App installation.

#### Policy security notes

- Grant the smallest permission set each workflow needs.
- Avoid allowing `pull_request_target`, `workflow_run`, `issue_comment`, and similar events unless the workflow never runs untrusted code. These events run with the default branch ref, so they match `branch: "main"` rules even when triggered from a fork.
- Anyone who can push to the allowed branch (or change the policy on the default branch) can obtain the configured permissions. Protect those branches.

### 2. Request a token in a workflow

```yaml
jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - id: eggy
        uses: mnrendra/eggy-token-setup@v1 # pin to a full commit SHA in production
      - run: gh release list
        env:
          GH_TOKEN: ${{ steps.eggy.outputs.token }}
```

The action requests an OIDC token whose audience is the broker origin (override with the `audience` input), exchanges it, masks the installation token, exposes it as the `token` output, and revokes it when the job finishes.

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

Common error statuses include `401` for a missing, invalid, expired, or replayed OIDC token; `403` for a blocked repository, an installation that cannot access the repository, or a policy denial; `422` when the App installation lacks requested permissions; `429` when a rate limit is exceeded; and `503` when the broker or GitHub is temporarily unavailable.

`GET /api/health` reports whether required configuration variables are present along with `release_version` (e.g., `v0.2.0` extracted automatically from `VERCEL_GIT_COMMIT_MESSAGE` on `release: v<version>` commits or `APP_VERSION`, otherwise `0.0.0-development`) and `deployment_version` (e.g., `production-<7-char-sha>`, `preview-<7-char-sha>`, or `development`). Ensure **Automatically expose System Environment Variables** is enabled in Vercel Project Settings → Environment Variables. It does not verify connectivity to GitHub or Redis.

## Configuration for broker operators

Set these required variables in the deployment environment:

| Variable | Description |
| --- | --- |
| `GITHUB_APP_ID` | GitHub App ID (numeric) |
| `GITHUB_APP_PRIVATE_KEY_BASE64` or `GITHUB_APP_PRIVATE_KEY` | App private key; Base64 is convenient for environment variables |
| `OIDC_AUDIENCE` | Exact audience requested by GitHub Actions. For the hosted instance this must be `https://eggy-token-broker.vercel.app` (the action's default audience is the broker origin) |
| `UPSTASH_REDIS_REST_URL` | Upstash Redis REST URL |
| `UPSTASH_REDIS_REST_TOKEN` | Upstash Redis REST token |

Redis provides replay protection, rate limiting, blocklists, and installation-ID caching. The broker fails closed when Redis is not configured. Optional settings include `ALLOWED_REPO_IDS`, `ALLOWED_OWNER_IDS` (allowlist mode when set), `BLOCKED_REPO_IDS`, `BLOCKED_OWNER_IDS`, `RATE_LIMIT_PER_MINUTE` (default `10`), `OWNER_RATE_LIMIT_PER_MINUTE` (default `20`), and `GLOBAL_RATE_LIMIT_PER_MINUTE` (default `200`). Rate-limit overrides must be positive integers. Runtime blocklists can also be managed in the Redis sets `gl:blocked:repos` and `gl:blocked:owners` (numeric IDs).

Recommended GitHub App settings: request only the permissions in the allowlist above, disable webhooks if unused, and rotate the private key if it may have been exposed.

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

## Contributing & Support

- [Contributing Guidelines](./CONTRIBUTING.md)
- [Code of Conduct](./CODE_OF_CONDUCT.md)
- [Support](./SUPPORT.md)
- [Security Policy](./SECURITY.md)

## License

[MIT](./LICENSE)
