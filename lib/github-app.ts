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

  if (!appId) {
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

  if (!res.ok) {
    console.error('[eggy-token-broker] Installation lookup failed:', res.status, await res.text())
    throw new BrokerHttpError(502, 'Failed to verify GitHub App installation.')
  }

  const data = (await res.json()) as { id: number }

  await setCachedInstallationId(claims.repositoryId, data.id)

  return data.id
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
        repositories: [claims.repo],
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

  if (tokenRes.status === 403 || tokenRes.status === 429) {
    console.error('[eggy-token-broker] Upstream rate limit hit:', tokenRes.status)
    throw new BrokerHttpError(503, 'GitHub API temporarily rate-limited. Retry shortly.')
  }

  if (!tokenRes.ok) {
    console.error('[eggy-token-broker] Token mint error:', tokenRes.status, await tokenRes.text())
    throw new BrokerHttpError(502, 'Failed to mint scoped installation token.')
  }

  const data = (await tokenRes.json()) as {
    token: string
    expires_at: string
    permissions: Record<string, string>
  }

  return {
    token: data.token,
    expiresAt: data.expires_at,
    permissions: data.permissions,
  }
}

/**
 * Read the policy exclusively from the default branch (without ?ref=).
 * The temporary contents:read token is revoked on a best-effort basis.
 */
export async function fetchRepoPolicyFile(claims: VerifiedOidcClaims): Promise<string> {
  const temp = await mintScopedToken(claims, { contents: 'read' })

  try {
    const res = await githubFetch(
      `/repos/${encodeURIComponent(claims.owner)}/${encodeURIComponent(claims.repo)}/contents/${POLICY_FILE_PATH}`,
      temp.token
    )

    if (res.status === 404) {
      throw new BrokerHttpError(
        403,
        `Missing ${POLICY_FILE_PATH} on the default branch of ${claims.repository}.`
      )
    }

    if (!res.ok) {
      throw new BrokerHttpError(502, `Failed to read ${POLICY_FILE_PATH} from GitHub.`)
    }

    const data = (await res.json()) as { content?: string; encoding?: string }

    if (!data.content || data.encoding !== 'base64') {
      throw new BrokerHttpError(403, `Malformed ${POLICY_FILE_PATH} response from GitHub.`)
    }

    return Buffer.from(data.content, 'base64').toString('utf8')
  } finally {
    try {
      const revokeRes = await githubFetch('/installation/token', temp.token, { method: 'DELETE' })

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
}
