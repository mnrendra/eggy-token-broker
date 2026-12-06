# Contributing Guidelines

Thank you for your interest in contributing to **eggy-token-broker**! Because this service holds a GitHub App private key and mints installation tokens across repositories, security and clarity take top priority.

By participating in this project, you agree to abide by our [Code of Conduct](./CODE_OF_CONDUCT.md). For security vulnerabilities, **do not** open a public issue or pull request — follow [SECURITY.md](./SECURITY.md) instead.

## Prerequisites

- **Node.js 22+** (CI runs on Node.js 24)
- **pnpm**
- **Vercel CLI** (optional, for `pnpm serve` local preview)

## GitOps Workflow (Mandatory)

This repository enforces a strict **1 Issue → 1 Branch (`from dev`) → 1 Pull Request** workflow:

### 1. Create an Issue ([.github/ISSUE_TEMPLATE.md](./.github/ISSUE_TEMPLATE.md))

Every Issue title **must** start with a valid commit prefix:

- **Regular task / fix / chore**: `<type>: <summary>` (e.g., `chore: update md files`, `feat: add rate limit header`, `fix: handle upstream 403`)
  - Valid types: `feat`, `fix`, `security`, `perf`, `refactor`, `docs`, `build`, `ci`, `chore`, `test`, `style`, `revert`.
  - When the Issue is created, GitHub Actions automatically creates a dedicated branch (`<type>/<slug>`) checked out from `dev`.
- **Release**: `release: v<major>.<minor>.<patch>` (e.g., `release: v1.0.0`), which must be strictly higher than the latest existing release tag.

### 2. Local Setup & Verification

```sh
git clone git@github.com:mnrendra/eggy-token-broker.git
cd eggy-token-broker
git fetch origin
git checkout <issue-branch-created-from-dev>

pnpm install
cp .env.example .env.local

# Type-check and run all unit tests
pnpm typecheck
pnpm test
```

Both `pnpm typecheck` and `pnpm test` must pass before submitting a pull request. Add unit tests (`*.test.ts`) alongside any new logic or bug fix.

### 3. Security Invariants

Every contribution must preserve these core security guarantees:

- **Fail-closed security store:** If Upstash Redis (`UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN`) or `OIDC_AUDIENCE` is missing or unreachable, deny requests (`503`) rather than bypassing blocklists, rate limits, or JTI replay checks.
- **Strict OIDC verification (`lib/oidc.ts`):** Verify `issuer` (`https://token.actions.githubusercontent.com`), `audience` (`OIDC_AUDIENCE`), `RS256` signature, `exp`/`iat`/`jti` presence, `maxTokenAge`, and JTI replay marker TTL covering token expiry.
- **Default-branch policy enforcement (`lib/github-app.ts`, `lib/policy.ts`):** Always fetch `.github/eggy-token-policy.json` from the repository's default branch (never pass `?ref=` from untrusted refs), revoke the temporary `contents:read` token in `finally`, and enforce the hard permission ceiling (`contents`, `pull_requests`, `issues`, `actions`, `metadata: read` — never `workflows`).
- **Immutable ID scoping:** Mint tokens using `repository_ids: [Number(claims.repositoryId)]` (never mutable repository names alone) and verify installation `account.id` matches `claims.ownerId`.
- **Zero secret leakage:** Never log raw JWTs, installation tokens, PEM keys, or Redis credentials, and set `Cache-Control: no-store` + `redirect: 'error'` on upstream/API calls.
- **Workflow hygiene:** Pin third-party GitHub Actions in `.github/workflows/` to full 40-char commit SHAs.

### 4. Pull Requests, Merge Strategy, & Releases ([.github/PULL_REQUEST_TEMPLATE.md](./.github/PULL_REQUEST_TEMPLATE.md))

- **1 Pull Request = 1 Issue**:
  - The Pull Request title **must match** the linked Issue title exactly.
  - `issues:` and `commits:` in the PR description are populated automatically by `eggy-gitops`, and merging the PR automatically closes the linked Issue.
- **Any branch → `dev` (Squash & Merge)**:
  - Title & resulting squash commit message match the PR title (`<type>: <summary>`). Never commit `.env` or `.env.local`.
- **`dev` → `main` (Create a Merge Commit — never Squash or Rebase)**:
  - Title & resulting merge commit message **must** be `release: v<version>` (e.g., `release: v1.0.0`).
  - Include a concise release note summary in the PR description (`issues:` and `commits:` will be placed below it automatically).
  - If `v<version>` increments the **MAJOR** version number, you **must** include `BREAKING CHANGE: <explanation>` in **both** the Pull Request description and the merge commit description.
  - If `v<version>` is lower than or equal to the latest existing release tag, CI blocks the PR and asks you to rename it.
  - Once merged to `main`, GitHub Actions automatically publishes Git tag `v<version>`, creates the GitHub Release notes, and updates floating `v<major>` and `v<major>.<minor>` tags.

Update [README.md](./README.md) whenever configuration variables, policy rules, or API responses change.

## Maintainer

[@mnrendra](https://github.com/mnrendra)
