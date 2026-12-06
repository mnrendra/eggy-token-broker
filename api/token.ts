import { BrokerHttpError, verifyGitHubOidcToken } from '../lib/oidc.js'
import { assertCandidateWorkflowRef, matchPolicy, parseAndValidatePolicy } from '../lib/policy.js'
import { assertNotBlocked, consumeOidcJti, enforceRateLimits } from '../lib/store.js'
import { fetchRepoPolicyFile, mintScopedToken } from '../lib/github-app.js'

export const maxDuration = 45

const MAX_AUTH_HEADER_BYTES = 8192

const NO_STORE_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store, no-cache, must-revalidate, private',
  Pragma: 'no-cache',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer'
}

function jsonResponse(
  body: unknown,
  status = 200
) {
  const bodyInit = JSON.stringify(body)
  const responseInit = { status, headers: NO_STORE_HEADERS }
  return new Response(bodyInit, responseInit)
}

function auditLog(
  entry: Record<string, unknown>
) {
  const log = JSON.stringify({ service: 'eggy-token-broker', ts: new Date().toISOString(), ...entry })
  console.log(log)
}

interface TokenHandlerDependencies {
  verifyGitHubOidcToken: typeof verifyGitHubOidcToken
  assertNotBlocked: typeof assertNotBlocked
  enforceRateLimits: typeof enforceRateLimits
  consumeOidcJti: typeof consumeOidcJti
  fetchRepoPolicyFile: typeof fetchRepoPolicyFile
  mintScopedToken: typeof mintScopedToken
}

const defaultDependencies: TokenHandlerDependencies = {
  verifyGitHubOidcToken,
  assertNotBlocked,
  enforceRateLimits,
  consumeOidcJti,
  fetchRepoPolicyFile,
  mintScopedToken
}

export function createTokenHandler(
  dependencies: TokenHandlerDependencies = defaultDependencies
) {
  return async function POST({
    headers
  }: Request): Promise<Response> {
    const startedAt = Date.now()

    let auditContext: Record<string, unknown> = {}

    try {
      const authHeader = headers.get('authorization') || ''

      if (!authHeader || authHeader.length > MAX_AUTH_HEADER_BYTES) {
        return jsonResponse({
          error: 'Invalid Authorization header.'
        }, 401)
      }

      const match = authHeader.match(/^Bearer\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\s*$/i)

      if (!match?.[1]) {
        return jsonResponse({
          error: 'Missing Bearer OIDC token.'
        }, 401)
      }

      const claims = await dependencies.verifyGitHubOidcToken(match[1])

      auditContext = {
        repository: claims.repository,
        repository_id: claims.repositoryId,
        owner_id: claims.ownerId,
        workflow_ref: claims.jobWorkflowRef,
        event: claims.eventName,
        actor: claims.actor,
        run_id: claims.runId,
        jti: claims.jti
      }

      await dependencies.assertNotBlocked(claims.repositoryId, claims.ownerId)
      await dependencies.enforceRateLimits(claims.repositoryId, claims.ownerId)
      await dependencies.consumeOidcJti(claims.jti, claims.expiresAt)

      assertCandidateWorkflowRef(claims)

      const rawPolicy = await dependencies.fetchRepoPolicyFile(claims)
      const policyConfig = parseAndValidatePolicy(rawPolicy)
      const matchedRule = matchPolicy(claims, policyConfig)

      const minted = await dependencies.mintScopedToken(claims, matchedRule.permissions)

      auditLog({
        ...auditContext,
        matched_workflow: matchedRule.workflow,
        outcome: 'issued',
        status: 200,
        ms: Date.now() - startedAt
      })

      return jsonResponse({
        token: minted.token,
        expires_at: minted.expiresAt,
        repository: claims.repository,
        permissions: minted.permissions
      }, 200)
    } catch (err) {
      if (err instanceof BrokerHttpError) {
        auditLog({
          ...auditContext,
          outcome: 'denied',
          status: err.status,
          reason: err.message,
          ms: Date.now() - startedAt
        })

        return jsonResponse({
          error: err.message
        }, err.status)
      }

      auditLog({
        ...auditContext,
        outcome: 'error',
        status: 500,
        reason: (err as Error).message,
        ms: Date.now() - startedAt
      })

      return jsonResponse({
        error: 'Internal broker error.'
      }, 500)
    }
  }
}

export const POST = createTokenHandler()
