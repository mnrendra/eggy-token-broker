# Security Policy

## Supported Versions

Security fixes are deployed continuously to the hosted broker (`https://eggy-token-broker.vercel.app`) and published in the latest stable release on `main`. Self-hosted operators should always run the latest release.

| Version | Supported |
| --- | --- |
| Latest release (`main`) | ✅ |
| Older releases | ❌ |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Instead, report vulnerabilities privately via GitHub's **[Private Vulnerability Reporting](https://github.com/mnrendra/eggy-token-broker/security/advisories/new)** ("Report a vulnerability" under the repository's **Security** tab).

Please include:

- Affected version(s), commit SHA, or endpoint (`/api/token`, `/api/health`)
- Clear reproduction steps or proof-of-concept request/claims
- Potential impact (e.g., cross-repository token minting, policy bypass, replay window, privilege escalation)

> **Never** include real GitHub App private keys, Upstash Redis tokens, OIDC JWTs, or `ghs_...` installation tokens in a report.

## Response & Disclosure Timeline

We follow **[Coordinated Vulnerability Disclosure](https://vuls.cert.org/confluence/display/CVD/Coordinated+Vulnerability+Disclosure)**:

- **Acknowledgement**: within **5 working days**
- **Remediation & coordinated advisory**: targeted within **14 days** for confirmed vulnerabilities, depending on severity and impact

## Security Architecture Highlights

- **Cryptographic OIDC verification**: `RS256` signature check against GitHub's JWKS, strict `issuer` & `audience`, bounded token age, and Redis `NX` JTI replay protection lasting past token expiry.
- **Fail-closed controls**: Redis-backed repository/owner blocklists and per-repo, per-owner, and global circuit-breaker rate limits fail closed (`503`) if unavailable.
- **Default-branch policy & hard permission ceiling**: `.github/eggy-token-policy.json` is fetched exclusively from the target repository's default branch with an ephemeral `contents:read` token that is immediately revoked; `workflows` permission is never allowed.
- **Immutable repository binding**: Tokens are scoped via numeric `repository_ids` and verified against `repository_owner_id`.
