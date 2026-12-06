import type { KeyObject } from 'node:crypto'
import type { VerifiedOidcClaims } from './oidc.js'

import { createPrivateKey } from 'node:crypto'
import { env } from 'node:process'
import { SignJWT } from 'jose'
import { BrokerHttpError } from './oidc.js'
import { POLICY_FILE_PATH } from './policy.js'
import { getCachedInstallationId, invalidateCachedInstallationId, setCachedInstallationId } from './store.js'

const GITHUB_API = 'https://api.github.com'
const UPSTREAM_TIMEOUT_MS = 5000
const MAX_POLICY_FILE_BYTES = 16_384
const MAX_UPSTREAM_LOG_CHARS = 512

async function boundedErrorSnippet(res: Response): Promise<string> {
  try {
    const raw = await res.text()
    const singleLine = raw.replace(/[\r\n]+/g, ' ').trim()
    return singleLine.length > MAX_UPSTREAM_LOG_CHARS
      ? `${singleLine.slice(0, MAX_UPSTREAM_LOG_CHARS)}…`
      : singleLine
  } catch {
    return ''
  }
}

let cachedPrivateKey: KeyObject | null = null

function getPrivateKeyObject(): KeyObject {
  if (cachedPrivateKey) return cachedPrivateKey

  const b64 = env.GITHUB_APP_PRIVATE_KEY_BASE64?.trim()
  const raw = env.GITHUB_APP_PRIVATE_KEY?.trim()
  const pem = b64 ? Buffer.from(b64, 'base64').toString('utf8') : raw?.replace(/\\n/g, '\n')

  if (!pem) {
    throw new BrokerHttpError(503, 'Broker key configuration incomplete.')
  }

  cachedPrivateKey = createPrivateKey(pem)

  return cachedPrivateKey
}

async function createAppJwt(): Promise<string> {
  const appId = env.GITHUB_APP_ID?.trim()

  if (!appId || !/^\d+$/.test(appId)) {
    throw new BrokerHttpError(503, 'Broker App ID configuration incomplete.')
  }

  const now = Math.floor(Date.now() / 1000)

  return new SignJWT({})
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuedAt(now - 30)
    .setExpirationTime(now + 60)
    .setIssuer(appId)
    .sign(getPrivateKeyObject())
}

async function githubFetch(
  path: string,
  authToken: string,
  init?: RequestInit
): Promise<Response> {
  try {
    return await fetch(`${GITHUB_API}${path}`, {
      ...init,
      // Never forward credentials to a redirect target.
      redirect: 'error',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      headers: {
        Authorization: `Bearer ${authToken}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'eggy-token-broker',
        ...(init?.headers || {})
      }
    })
  } catch (err) {
    console.error('[eggy-token-broker] Upstream GitHub fetch error:', (err as Error).message)
    throw new BrokerHttpError(504, 'Upstream GitHub API timed out or unreachable.')
  }
}

function isRateLimited(res: Response): boolean {
  return res.status === 429 || (res.status === 403 && res.headers.get('x-ratelimit-remaining') === '0')
}

async function resolveInstallationId(
  claims: VerifiedOidcClaims,
  appJwt: string,
  bypassCache = false
): Promise<number> {
  if (!bypassCache) {
    const cached = await getCachedInstallationId(claims.repositoryId)

    if (cached) return cached
  }

  const res = await githubFetch(
    `/repos/${encodeURIComponent(claims.owner)}/${encodeURIComponent(claims.repo)}/installation`,
    appJwt
  )

  if (res.status === 404) {
    throw new BrokerHttpError(403, `GitHub App is not installed on ${claims.repository}.`)
  }

  if (isRateLimited(res)) {
    throw new BrokerHttpError(503, 'GitHub API temporarily rate-limited. Retry shortly.')
  }

  if (!res.ok) {
    console.error('[eggy-token-broker] Installation lookup failed:', res.status, await boundedErrorSnippet(res))
    throw new BrokerHttpError(502, 'Failed to verify GitHub App installation.')
  }

  const data = (await res.json()) as { id?: unknown; account?: { id?: unknown } | null }
  const installationId = data.id
  const accountId = data.account?.id

  if (typeof installationId !== 'number' || !Number.isSafeInteger(installationId) || installationId < 1) {
    throw new BrokerHttpError(502, 'GitHub returned a malformed installation response.')
  }

  // Fail closed: the installation must always include a numeric account.id matching
  // the immutable repository_owner_id asserted by the signed OIDC token.
  if (typeof accountId !== 'number' || !Number.isSafeInteger(accountId) || accountId < 1) {
    throw new BrokerHttpError(502, 'GitHub returned an installation without a valid account ID.')
  }

  if (String(accountId) !== claims.ownerId) {
    console.error('[eggy-token-broker] Installation account mismatch for', claims.repository)
    throw new BrokerHttpError(403, 'GitHub App installation does not belong to the repository owner.')
  }

  await setCachedInstallationId(claims.repositoryId, installationId)

  return installationId
}

export async function mintScopedToken(
  claims: VerifiedOidcClaims,
  permissions: Record<string, 'read' | 'write'>
) {
  const appJwt = await createAppJwt()

  const requestToken = async (installationId: number) =>
    githubFetch(`/app/installations/${installationId}/access_tokens`, appJwt, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        // Scope by immutable repository ID, not by (renameable) name.
        repository_ids: [Number(claims.repositoryId)],
        permissions
      })
    })

  let installationId = await resolveInstallationId(claims, appJwt, false)

  let tokenRes = await requestToken(installationId)

  if (tokenRes.status === 404) {
    await invalidateCachedInstallationId(claims.repositoryId)
    installationId = await resolveInstallationId(claims, appJwt, true)
    tokenRes = await requestToken(installationId)
  }

  if (tokenRes.status === 422) {
    console.warn('[eggy-token-broker] 422 permission mismatch for', claims.repository)
    throw new BrokerHttpError(
      422,
      'GitHub App installation permissions are outdated. Please accept the latest App permissions in your repository settings.'
    )
  }

  if (isRateLimited(tokenRes)) {
    console.error('[eggy-token-broker] Upstream rate limit hit:', tokenRes.status)
    throw new BrokerHttpError(503, 'GitHub API temporarily rate-limited. Retry shortly.')
  }

  if (tokenRes.status === 403) {
    console.error('[eggy-token-broker] Token mint forbidden:', tokenRes.status, await boundedErrorSnippet(tokenRes))
    throw new BrokerHttpError(403, 'GitHub App installation cannot access this repository (suspended or not selected).')
  }

  if (!tokenRes.ok) {
    console.error('[eggy-token-broker] Token mint error:', tokenRes.status, await boundedErrorSnippet(tokenRes))
    throw new BrokerHttpError(502, 'Failed to mint scoped installation token.')
  }

  const data = (await tokenRes.json()) as {
    token?: unknown
    expires_at?: unknown
    permissions?: unknown
  }

  if (
    typeof data.token !== 'string' ||
    !/^[\x21-\x7e]{20,4096}$/.test(data.token) ||
    typeof data.expires_at !== 'string'
  ) {
    throw new BrokerHttpError(502, 'GitHub returned a malformed installation token response.')
  }

  return {
    token: data.token,
    expiresAt: data.expires_at,
    permissions: (data.permissions && typeof data.permissions === 'object' ? data.permissions : {}) as Record<string, string>
  }
}

async function revokeInstallationToken(token: string): Promise<void> {
  try {
    const revokeRes = await githubFetch('/installation/token', token, { method: 'DELETE' })

    if (!revokeRes.ok) {
      console.warn('[eggy-token-broker] Temporary token revocation failed:', revokeRes.status)
    }
  } catch (err) {
    console.warn(
      '[eggy-token-broker] Temporary token revocation request failed:',
      err instanceof Error ? err.message : 'Unknown error'
    )
  }
}

async function readPolicyAt(
  claims: VerifiedOidcClaims,
  path: string,
  token: string
): Promise<string | null> {
  // No ?ref= : the Contents API always resolves the repository default branch.
  const res = await githubFetch(
    `/repos/${encodeURIComponent(claims.owner)}/${encodeURIComponent(claims.repo)}/contents/${path}`,
    token
  )

  if (res.status === 404) return null

  if (!res.ok) {
    throw new BrokerHttpError(502, `Failed to read ${path} from GitHub.`)
  }

  const rawData: unknown = await res.json()

  if (!rawData || typeof rawData !== 'object' || Array.isArray(rawData)) {
    throw new BrokerHttpError(403, `${path} must be a regular file.`)
  }

  const data = rawData as {
    type?: unknown
    target?: unknown
    size?: unknown
    content?: unknown
    encoding?: unknown
  }

  if (data.type !== 'file' || data.target !== undefined) {
    throw new BrokerHttpError(403, `${path} must be a regular file (symlinks and directories are not allowed).`)
  }

  if (typeof data.size === 'number' && data.size > MAX_POLICY_FILE_BYTES) {
    throw new BrokerHttpError(403, `Policy file exceeds ${MAX_POLICY_FILE_BYTES} bytes limit.`)
  }

  if (typeof data.content !== 'string' || data.encoding !== 'base64') {
    throw new BrokerHttpError(403, `Malformed ${path} response from GitHub.`)
  }

  return Buffer.from(data.content, 'base64').toString('utf8')
}

/**
 * Read `.github/eggy-token-policy.json` exclusively from the default branch
 * (without ?ref=). The temporary contents:read token is revoked on a
 * best-effort basis.
 */
export async function fetchRepoPolicyFile(claims: VerifiedOidcClaims): Promise<string> {
  const temp = await mintScopedToken(claims, { contents: 'read' })

  try {
    const policy = await readPolicyAt(claims, POLICY_FILE_PATH, temp.token)

    if (policy !== null) return policy

    throw new BrokerHttpError(
      403,
      `Missing ${POLICY_FILE_PATH} on the default branch of ${claims.repository}.`
    )
  } finally {
    await revokeInstallationToken(temp.token)
  }
}
