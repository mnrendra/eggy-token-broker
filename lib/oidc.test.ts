import assert from 'node:assert/strict'
import { test } from 'node:test'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import { BrokerHttpError, verifyGitHubOidcToken } from './oidc.js'

const ISSUER = 'https://token.actions.githubusercontent.com'
const AUDIENCE = 'https://broker.example'
const { privateKey, publicKey } = await generateKeyPair('RS256')
const publicJwk = await exportJWK(publicKey)
publicJwk.kid = 'oidc-test-key'
publicJwk.alg = 'RS256'
publicJwk.use = 'sig'

const validClaims = {
  repository: 'octo/example',
  repository_id: '123',
  repository_owner_id: '456',
  job_workflow_ref: 'octo/example/.github/workflows/release.yml@refs/heads/main',
  event_name: 'push'
}

async function createToken(
  claims: Record<string, unknown> = validClaims,
  audience = AUDIENCE
): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: 'oidc-test-key' })
    .setIssuer(ISSUER)
    .setAudience(audience)
    .setIssuedAt()
    .setExpirationTime('5m')
    .setJti('oidc-test-jti')
    .sign(privateKey)
}

async function withJwksResponse<T>(run: () => Promise<T>): Promise<T> {
  const previousFetch = globalThis.fetch
  globalThis.fetch = async () => Response.json({ keys: [publicJwk] })

  try {
    return await run()
  } finally {
    globalThis.fetch = previousFetch
  }
}

test('verifies a GitHub OIDC token and maps its identity claims', async () => {
  const previousAudience = process.env.OIDC_AUDIENCE
  process.env.OIDC_AUDIENCE = AUDIENCE

  try {
    await withJwksResponse(async () => {
      const claims = await verifyGitHubOidcToken(await createToken())

      assert.deepEqual(claims, {
        owner: 'octo',
        repo: 'example',
        repository: 'octo/example',
        repositoryId: '123',
        ownerId: '456',
        jobWorkflowRef: 'octo/example/.github/workflows/release.yml@refs/heads/main',
        eventName: 'push',
        actor: 'unknown',
        runId: 'unknown',
        jti: 'oidc-test-jti'
      })
    })
  } finally {
    if (previousAudience === undefined) delete process.env.OIDC_AUDIENCE
    else process.env.OIDC_AUDIENCE = previousAudience
  }
})

test('rejects a token with a different audience', async () => {
  const previousAudience = process.env.OIDC_AUDIENCE
  process.env.OIDC_AUDIENCE = AUDIENCE

  try {
    await withJwksResponse(async () => {
      await assert.rejects(
        verifyGitHubOidcToken(await createToken(validClaims, 'https://wrong-audience.example')),
        (error: unknown) => error instanceof BrokerHttpError && error.status === 401
      )
    })
  } finally {
    if (previousAudience === undefined) delete process.env.OIDC_AUDIENCE
    else process.env.OIDC_AUDIENCE = previousAudience
  }
})

test('rejects malformed repository identity claims', async () => {
  const previousAudience = process.env.OIDC_AUDIENCE
  process.env.OIDC_AUDIENCE = AUDIENCE

  try {
    await withJwksResponse(async () => {
      const malformedClaims = { ...validClaims, repository: 'octo/example/extra' }

      await assert.rejects(
        verifyGitHubOidcToken(await createToken(malformedClaims)),
        (error: unknown) => error instanceof BrokerHttpError && error.status === 403
      )
    })
  } finally {
    if (previousAudience === undefined) delete process.env.OIDC_AUDIENCE
    else process.env.OIDC_AUDIENCE = previousAudience
  }
})
