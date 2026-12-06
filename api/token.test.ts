import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { VerifiedOidcClaims } from '../lib/oidc.js'
import { createTokenHandler, POST } from './token.js'

test('rejects a request without an Authorization header', async () => {
  const response = await POST(new Request('https://broker.example/api/token', { method: 'POST' }))

  assert.equal(response.status, 401)
  assert.deepEqual(await response.json(), { error: 'Invalid Authorization header.' })
  assert.equal(response.headers.get('cache-control'), 'no-store, no-cache, must-revalidate, private')
})

test('rejects an Authorization header without a Bearer token', async () => {
  const request = new Request('https://broker.example/api/token', {
    method: 'POST',
    headers: { authorization: 'Basic credentials' }
  })

  const response = await POST(request)

  assert.equal(response.status, 401)
  assert.deepEqual(await response.json(), { error: 'Missing Bearer OIDC token.' })
})

test('rejects an oversized Authorization header', async () => {
  const request = new Request('https://broker.example/api/token', {
    method: 'POST',
    headers: { authorization: `Bearer ${'x'.repeat(8192)}` }
  })

  const response = await POST(request)

  assert.equal(response.status, 401)
  assert.deepEqual(await response.json(), { error: 'Invalid Authorization header.' })
})

test('returns a configuration error when the OIDC audience is missing', async () => {
  const previousAudience = process.env.OIDC_AUDIENCE
  const previousLog = console.log
  delete process.env.OIDC_AUDIENCE
  console.log = () => {}

  try {
    const request = new Request('https://broker.example/api/token', {
      method: 'POST',
      headers: { authorization: 'Bearer aaa.bbb.ccc' }
    })

    const response = await POST(request)

    assert.equal(response.status, 503)
    assert.deepEqual(await response.json(), { error: 'Broker configuration incomplete.' })
  } finally {
    console.log = previousLog
    if (previousAudience === undefined) delete process.env.OIDC_AUDIENCE
    else process.env.OIDC_AUDIENCE = previousAudience
  }
})

test('reads the current repository policy for every token request', async () => {
  const claims: VerifiedOidcClaims = {
    owner: 'octo',
    repo: 'example',
    repository: 'octo/example',
    repositoryId: '123',
    ownerId: '456',
    jobWorkflowRef: 'octo/example/.github/workflows/release.yml@refs/heads/main',
    eventName: 'push',
    actor: 'octocat',
    runId: '789',
    jti: 'unique-test-id',
    expiresAt: 1_900_000_000
  }
  let currentPermission: 'read' | 'write' = 'read'
  let policyFetches = 0
  const previousLog = console.log
  console.log = () => {}

  const handler = createTokenHandler({
    verifyGitHubOidcToken: async () => claims,
    assertNotBlocked: async () => {},
    enforceRateLimits: async () => {},
    consumeOidcJti: async () => {},
    fetchRepoPolicyFile: async () => {
      policyFetches += 1
      return JSON.stringify({
        policies: [{
          workflow: 'release.yml',
          branch: 'main',
          events: ['push'],
          permissions: { contents: currentPermission }
        }]
      })
    },
    mintScopedToken: async (_verifiedClaims, permissions) => ({
      token: 'github-token',
      expiresAt: '2030-01-01T00:00:00Z',
      permissions
    })
  })

  try {
    const request = new Request('https://broker.example/api/token', {
      method: 'POST',
      headers: { authorization: 'Bearer test-oidc.token-header.signature' }
    })

    const firstResponse = await handler(request)
    const firstBody = await firstResponse.json() as { permissions: Record<string, string> }

    currentPermission = 'write'

    const secondResponse = await handler(request)
    const secondBody = await secondResponse.json() as { permissions: Record<string, string> }

    assert.equal(firstResponse.status, 200)
    assert.equal(secondResponse.status, 200)
    assert.equal(policyFetches, 2)
    assert.deepEqual(firstBody.permissions, { contents: 'read' })
    assert.deepEqual(secondBody.permissions, { contents: 'write' })
  } finally {
    console.log = previousLog
  }
})

test('rejects a Bearer value that is not a compact JWS', async () => {
  const request = new Request('https://broker.example/api/token', {
    method: 'POST',
    headers: { authorization: 'Bearer not a jwt' }
  })

  const response = await POST(request)

  assert.equal(response.status, 401)
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff')
})

test('rejects pull request merge refs and cross-repo workflows before fetching policy from GitHub', async () => {
  let policyFetches = 0
  const previousLog = console.log
  console.log = () => {}

  try {
    for (const badRef of [
      'octo/example/.github/workflows/pr.yml@refs/pull/12/merge',
      'evil/other/.github/workflows/release.yml@refs/heads/main',
      'octo/example/.github/workflows/release.yml@refs/tags/v1.0.0'
    ]) {
      const handler = createTokenHandler({
        verifyGitHubOidcToken: async () => ({
          owner: 'octo',
          repo: 'example',
          repository: 'octo/example',
          repositoryId: '123',
          ownerId: '456',
          jobWorkflowRef: badRef,
          eventName: 'pull_request',
          actor: 'octocat',
          runId: '789',
          jti: 'unique-test-id',
          expiresAt: 1_900_000_000
        }),
        assertNotBlocked: async () => {},
        enforceRateLimits: async () => {},
        consumeOidcJti: async () => {},
        fetchRepoPolicyFile: async () => {
          policyFetches += 1
          return '{"policies":[]}'
        },
        mintScopedToken: async () => ({
          token: 'github-token',
          expiresAt: '2030-01-01T00:00:00Z',
          permissions: {}
        })
      })

      const res = await handler(
        new Request('https://broker.example/api/token', {
          method: 'POST',
          headers: { authorization: 'Bearer test-oidc.token-header.signature' }
        })
      )
      assert.equal(res.status, 403, badRef)
    }

    assert.equal(policyFetches, 0)
  } finally {
    console.log = previousLog
  }
})
