# AGENTS.md

Instructions for AI coding agents working in **eggy-token-broker** (a TypeScript ESM service deployed on Vercel that verifies GitHub Actions OIDC JWTs, evaluates target-repository default-branch policies, and mints short-lived, single-repository GitHub App installation tokens).

## Repository Layout

- `api/token.ts` (`api/token.test.ts`) — `POST /api/token` handler: parses compact-JWS `Bearer` header, orchestrates OIDC verification → blocklist → rate limit → JTI replay consumption → default-branch policy evaluation → scoped token minting, and emits structured JSON audit logs.
- `api/health.ts` (`api/health.test.ts`) — `GET /api/health` readiness check reporting `status`, `release_version`, and `deployment_version` (configuration & Vercel deployment metadata only; never exposes secret values).
- `lib/oidc.ts` (`lib/oidc.test.ts`) — Verifies GitHub Actions OIDC JWTs against `https://token.actions.githubusercontent.com/.well-known/jwks` (`RS256`, `OIDC_AUDIENCE`, `maxTokenAge: 15m`, required `exp`/`iat`/`jti`, strict claim regexes).
- `lib/store.ts` (`lib/store.test.ts`) — Fail-closed Upstash Redis security store: repo/owner allowlists & blocklists (`ALLOWED_REPO_IDS`, `ALLOWED_OWNER_IDS`, `BLOCKED_REPO_IDS`, `BLOCKED_OWNER_IDS`, `gl:blocked:*`), fixed-window rate limits + global circuit breaker, JTI replay prevention (`jtiTtlSeconds`), and installation ID cache.
- `lib/policy.ts` (`lib/policy.test.ts`) — Parses and validates `.github/eggy-token-policy.json` (max 16 KiB, 1–20 rules, hard permission allowlist) and matches `claims.jobWorkflowRef` + `claims.eventName`.
- `lib/github-app.ts` (`lib/github-app.test.ts`) — Signs GitHub App RS256 JWTs, resolves/verifies installation ownership (`account.id === claims.ownerId`), mints tokens scoped by immutable `repository_ids`, fetches `.github/eggy-token-policy.json` from the default branch (no `?ref=`), and revokes the temporary `contents:read` token in `finally`.
- `.github/workflows/{ci,issue,pr,release}.yml` — CI and GitOps governance/release workflows powered by [`mnrendra/eggy-gitops`](https://github.com/mnrendra/eggy-gitops).

## Required Verification Commands

Run both commands with **pnpm** before declaring any task complete:

```sh
pnpm typecheck
pnpm test
```

## Non-Negotiable Security & Engineering Rules

1. **Fail closed everywhere.** Missing/invalid `OIDC_AUDIENCE`, GitHub App credentials, or Upstash Redis config/connectivity must fail closed (`503`), never fall back to in-memory or fail-open behavior in serverless functions.
2. **Preserve OIDC & replay invariants.**
   - Lock `jwtVerify` to `algorithms: ['RS256']`, `issuer: 'https://token.actions.githubusercontent.com'`, `audience: expectedAudience`, `requiredClaims: ['exp', 'iat', 'jti']`, and `maxTokenAge`.
   - Keep Redis JTI replay marker TTL >= remaining token lifetime + clock-skew margin (`jtiTtlSeconds(claims.expiresAt)`).
3. **Preserve tenant isolation & permission ceilings.**
   - Always fetch `.github/eggy-token-policy.json` (never `.github/gh-token-policy.json`) from the default branch **without** `?ref=`, and always revoke the temporary `contents:read` token in a `finally` block.
   - Never add `workflows` or admin/org permissions to `ALLOWED_PERMISSIONS` unless explicitly requested and security-reviewed by the user.
   - Always scope minted tokens via numeric `repository_ids: [Number(claims.repositoryId)]` (never mutable repository names) and check `data.account?.id` against `claims.ownerId`.
4. **Protect secrets & upstream calls.**
   - Never read, print, or commit `.env` / `.env.local` secret values; never log raw JWTs, `ghs_...` tokens, PEM keys, or Redis tokens.
   - Keep `redirect: 'error'` and `AbortSignal.timeout(...)` on all upstream `githubFetch` calls, and `Cache-Control: no-store` + `X-Content-Type-Options: nosniff` on API responses.
5. **Keep dependencies lean.** Do not add runtime dependencies without strong justification (`pnpm` is the package manager; keep CI-only release tooling out of production `dependencies`).
6. **GitOps & workflow discipline.**
   - Pin all third-party GitHub Actions in `.github/workflows/*.yml` to full 40-char commit SHAs with `persist-credentials: false`.
   - Every Issue title must start with `<type>: <summary>` (e.g., `chore: update md files`) or `release: v<version>` (e.g., `release: v1.0.0`). Regular issues auto-create a working branch from `dev`.
   - 1 PR = 1 Issue with identical title and linked `Closes #<number>`. PRs into `dev` use **Squash & Merge**; PRs from `dev` into `main` use **Create a Merge Commit** titled `release: v<version>` (> latest existing release, with short release notes, plus `BREAKING CHANGE:` in PR & commit description whenever bumping major version).
   - Scope edits strictly to the requested task; do not commit, tag, push, or deploy to Vercel unless explicitly asked by the user.
