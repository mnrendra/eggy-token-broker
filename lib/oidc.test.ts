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
  process.env.OIDC_AUDIENCE = `${AUDIENCE}/`

  try {
    await withJwksResponse(async () => {
      const token = await createToken()
      const claims = await verifyGitHubOidcToken(token)
      const { exp } = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')) as { exp: number }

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
        jti: 'oidc-test-jti',
        expiresAt: exp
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

async function withAudience<T>(run: () => Promise<T>): Promise<T> {
  const previousAudience = process.env.OIDC_AUDIENCE
  process.env.OIDC_AUDIENCE = AUDIENCE

  try {
    return await withJwksResponse(run)
  } finally {
    if (previousAudience === undefined) delete process.env.OIDC_AUDIENCE
    else process.env.OIDC_AUDIENCE = previousAudience
  }
}

test('rejects a token issued too long ago even if not yet expired', async () => {
  await withAudience(async () => {
    const issuedAt = Math.floor(Date.now() / 1000) - 3600
    const token = await new SignJWT(validClaims)
      .setProtectedHeader({ alg: 'RS256', kid: 'oidc-test-key' })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt(issuedAt)
      .setExpirationTime(issuedAt + 7200)
      .setJti('old-jti')
      .sign(privateKey)

    await assert.rejects(
      verifyGitHubOidcToken(token),
      (error: unknown) => error instanceof BrokerHttpError && error.status === 401
    )
  })
})

test('rejects a token without a jti claim', async () => {
  await withAudience(async () => {
    const token = await new SignJWT(validClaims)
      .setProtectedHeader({ alg: 'RS256', kid: 'oidc-test-key' })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(privateKey)

    await assert.rejects(
      verifyGitHubOidcToken(token),
      (error: unknown) => error instanceof BrokerHttpError && error.status === 401
    )
  })
})

test('rejects a token with a malformed job_workflow_ref', async () => {
  await withAudience(async () => {
    await assert.rejects(
      verifyGitHubOidcToken(await createToken({ ...validClaims, job_workflow_ref: 'release.yml' })),
      (error: unknown) => error instanceof BrokerHttpError && error.status === 403
    )
  })
})
