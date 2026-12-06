# GitHub Copilot Instructions — eggy-token-broker

This repository is a TypeScript ESM serverless service (Vercel + Upstash Redis + `jose`) that exchanges GitHub Actions OIDC JWTs for short-lived, single-repository GitHub App installation tokens governed by `.github/eggy-token-policy.json` on each target repository's default branch.

See [AGENTS.md](../AGENTS.md) and [CONTRIBUTING.md](../CONTRIBUTING.md) for complete architecture and contribution rules.

## Key Guidelines for Code Generation & Code Review

- **Multi-tenant security & isolation (critical):**
  - Flag any change that reads policy from a non-default branch (e.g., passing `?ref=` to the GitHub Contents API) or skips revoking the temporary `contents:read` token in `finally`.
  - Policy path must be `.github/eggy-token-policy.json` only, and permissions must stay capped by `ALLOWED_PERMISSIONS` (`contents`, `pull_requests`, `issues`, `actions`, `metadata: read` — never `workflows`).
  - Token minting must scope by immutable `repository_ids: [Number(claims.repositoryId)]` (not repository name) and verify installation `account.id` matches `claims.ownerId`.
- **OIDC & replay hardening:**
  - `verifyGitHubOidcToken` must enforce `algorithms: ['RS256']`, exact `issuer` and `audience`, `requiredClaims: ['exp', 'iat', 'jti']`, `maxTokenAge`, and strict claim regex validation.
  - `consumeOidcJti` must store JTI markers with `nx: true` and a TTL covering `claims.expiresAt` plus clock tolerance (`jtiTtlSeconds`).
  - Missing Redis or OIDC configuration must always fail closed (`503`).
- **Secret & HTTP hygiene:**
  - Never log JWTs, installation tokens, private keys, or Redis credentials.
  - Keep `redirect: 'error'` and `AbortSignal.timeout` on upstream `fetch` calls, and `Cache-Control: no-store` + `X-Content-Type-Options: nosniff` on responses.
- **Tooling, tests, & workflows:**
  - Use **pnpm** (`pnpm typecheck` and `pnpm test` via `node:test`). Add unit tests (`*.test.ts`) with mocked `fetch` for every behavioral change.
  - Pin all GitHub Actions in `.github/workflows/` to full 40-char commit SHAs with least-privilege `permissions` and `persist-credentials: false`.
  - Follow the repository's 1 Issue = 1 Branch (from `dev`) = 1 PR workflow: squash-merge `<type>: <summary>` PRs into `dev`, and merge-commit `release: v<version>` PRs from `dev` into `main` (version strictly greater than existing tags; include concise release notes, plus `BREAKING CHANGE:` in PR & commit description when bumping major version).
