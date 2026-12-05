import type { JWTPayload } from 'jose'

import { env } from 'node:process'
import { createRemoteJWKSet, jwtVerify } from 'jose'

const GITHUB_OIDC_ISSUER = 'https://token.actions.githubusercontent.com'
const GITHUB_OIDC_JWKS_URL = new URL(`${GITHUB_OIDC_ISSUER}/.well-known/jwks`)
const GITHUB_OIDC_JWKS_OPT = { timeoutDuration: 5_000, cooldownDuration: 30_000 }
const GITHUB_OIDC_JWKS = createRemoteJWKSet(GITHUB_OIDC_JWKS_URL, GITHUB_OIDC_JWKS_OPT)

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

export async function verifyGitHubOidcToken(
  token: string
): Promise<VerifiedOidcClaims> {
  const expectedAudience = env.OIDC_AUDIENCE?.trim()

  if (!expectedAudience) {
    throw new BrokerHttpError(503, 'Broker configuration incomplete.')
  }

  let payload: JWTPayload

  try {
    const verified = await jwtVerify(token, GITHUB_OIDC_JWKS, {
      issuer: GITHUB_OIDC_ISSUER,
      audience: expectedAudience,
      clockTolerance: 15
    })

    payload = verified.payload
  } catch {
    throw new BrokerHttpError(401, 'Invalid or expired GitHub OIDC token.')
  }

  const repository = typeof payload.repository === 'string' ? payload.repository : ''
  const repositoryId = typeof payload.repository_id === 'string' ? payload.repository_id : ''
  const ownerId = typeof payload.repository_owner_id === 'string' ? payload.repository_owner_id : ''
  const jobWorkflowRef = typeof payload.job_workflow_ref === 'string' ? payload.job_workflow_ref : ''
  const eventName = typeof payload.event_name === 'string' ? payload.event_name : ''
  const actor = typeof payload.actor === 'string' ? payload.actor : 'unknown'
  const runId = typeof payload.run_id === 'string' ? payload.run_id : 'unknown'
  const jti = typeof payload.jti === 'string' ? payload.jti : ''

  if (
    !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository) ||
    !/^\d+$/.test(repositoryId) ||
    !/^\d+$/.test(ownerId) ||
    !jobWorkflowRef ||
    !eventName ||
    !jti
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
    jti
  }
}
