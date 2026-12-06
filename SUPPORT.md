# Support

Need help using or self-hosting **eggy-token-broker**? Use the channels below so your question gets answered quickly and safely.

## Documentation

Before opening a thread, check:

1. [README.md](./README.md) — architecture, `.github/eggy-token-policy.json` schema, required environment variables (`OIDC_AUDIENCE`, `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY_BASE64`, Upstash Redis), and HTTP status codes.
2. [eggy-token-setup documentation](https://github.com/mnrendra/eggy-token-setup#readme) — GitHub Action usage, inputs, outputs, and workflow permissions (`id-token: write`).

## Where to Ask

- **Usage, policy, & self-hosting questions**: open a [GitHub Discussion](https://github.com/mnrendra/eggy-token-broker/discussions).
- **Verified bugs & feature requests**: search existing [GitHub Issues](https://github.com/mnrendra/eggy-token-broker/issues) and open a new issue using the appropriate template.
- **Security vulnerabilities**: **do not** post publicly — follow [SECURITY.md](./SECURITY.md) to submit a private security advisory.

> Never share real `GITHUB_APP_PRIVATE_KEY*`, `UPSTASH_REDIS_REST_TOKEN`, OIDC JWTs, or `ghs_...` installation tokens in issues or discussions.
