import type { JWTPayload } from 'jose'

import { env } from 'node:process'
import { createRemoteJWKSet, jwtVerify } from 'jose'

const GITHUB_OIDC_ISSUER = 'https://token.actions.githubusercontent.com'
const GITHUB_OIDC_JWKS_URL = new URL(`${GITHUB_OIDC_ISSUER}/.well-known/jwks`)
const GITHUB_OIDC_JWKS_OPT = { timeoutDuration: 5_000, cooldownDuration: 30_000 }
const GITHUB_OIDC_JWKS = createRemoteJWKSet(GITHUB_OIDC_JWKS_URL, GITHUB_OIDC_JWKS_OPT)

// GitHub Actions OIDC tokens are short-lived; reject anything issued too long ago
// even if its `exp` claim would still allow it.
const MAX_OIDC_TOKEN_AGE = '15m'

const REPOSITORY_REGEX = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/
const NUMERIC_ID_REGEX = /^\d{1,20}$/
const JTI_REGEX = /^[A-Za-z0-9_.:-]{1,128}$/
const EVENT_NAME_REGEX = /^[a-z_]{1,64}$/
const JOB_WORKFLOW_REF_REGEX = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/\.github\/workflows\/[^@\s]+@refs\/[^\s]+$/

export interface VerifiedOidcClaims {
  owner: string
  repo: string
  repository: string
  repositoryId: string
  ownerId: string
  jobWorkflowRef: string
  eventName: string
  actor: string
  runId: string
  jti: string
  /** OIDC token expiry, seconds since epoch. */
  expiresAt: number
}

export class BrokerHttpError extends Error {
  constructor(
    public readonly status: number,
    message: string
  ) {
    super(message)
    this.name = 'BrokerHttpError'
  }
}

function stringClaim(
  payload: JWTPayload,
  name: string
): string {
  const value = payload[name]
  return typeof value === 'string' ? value : ''
}

export async function verifyGitHubOidcToken(
  token: string
): Promise<VerifiedOidcClaims> {
  const expectedAudience = env.OIDC_AUDIENCE?.trim().replace(/\/+$/, '')

  if (!expectedAudience) {
    throw new BrokerHttpError(503, 'Broker configuration incomplete.')
  }

  let payload: JWTPayload

  try {
    const verified = await jwtVerify(token, GITHUB_OIDC_JWKS, {
      issuer: GITHUB_OIDC_ISSUER,
      audience: expectedAudience,
      algorithms: ['RS256'],
      requiredClaims: ['exp', 'iat', 'jti'],
      maxTokenAge: MAX_OIDC_TOKEN_AGE,
      clockTolerance: 15
    })

    payload = verified.payload
  } catch {
    throw new BrokerHttpError(401, 'Invalid or expired GitHub OIDC token.')
  }

  const repository = stringClaim(payload, 'repository')
  const repositoryId = stringClaim(payload, 'repository_id')
  const ownerId = stringClaim(payload, 'repository_owner_id')
  const jobWorkflowRef = stringClaim(payload, 'job_workflow_ref')
  const eventName = stringClaim(payload, 'event_name')
  const actor = stringClaim(payload, 'actor') || 'unknown'
  const runId = stringClaim(payload, 'run_id') || 'unknown'
  const jti = typeof payload.jti === 'string' ? payload.jti : ''
  const expiresAt = typeof payload.exp === 'number' ? payload.exp : 0

  if (
    !REPOSITORY_REGEX.test(repository) ||
    !NUMERIC_ID_REGEX.test(repositoryId) ||
    !NUMERIC_ID_REGEX.test(ownerId) ||
    !JOB_WORKFLOW_REF_REGEX.test(jobWorkflowRef) ||
    !EVENT_NAME_REGEX.test(eventName) ||
    !JTI_REGEX.test(jti) ||
    !Number.isSafeInteger(expiresAt)
  ) {
    throw new BrokerHttpError(403, 'Missing or malformed OIDC identity claims.')
  }

  const [owner, repo] = repository.split('/')

  return {
    owner,
    repo,
    repository,
    repositoryId,
    ownerId,
    jobWorkflowRef,
    eventName,
    actor,
    runId,
    jti,
    expiresAt
  }
}
