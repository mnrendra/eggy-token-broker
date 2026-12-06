import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { test } from 'node:test'
import { importSPKI, jwtVerify } from 'jose'
import { BrokerHttpError, type VerifiedOidcClaims } from './oidc.js'
import { fetchRepoPolicyFile, mintScopedToken } from './github-app.js'

const { privateKey: generatedPrivateKey, publicKey: generatedPublicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' }
})
const privatePem = generatedPrivateKey
const publicPem = generatedPublicKey
const verificationKey = await importSPKI(publicPem, 'RS256')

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
  jti: 'unit-test-jti',
  expiresAt: 1_900_000_000
}

const installationCache = new Map<string, string>()
let installationStatus = 200
let installationAccountId: number | null = 456
let tokenStatuses: number[] = []
let policyContent: string | null = null
let policyResponseOverride: unknown = undefined
let revokeStatus = 204
let requests: Array<{ url: string; method: string; body: unknown }> = []

function resetMockState(): void {
  installationCache.clear()
  installationStatus = 200
  installationAccountId = 456
  tokenStatuses = []
  policyContent = null
  policyResponseOverride = undefined
  revokeStatus = 204
  requests = []
}

const mockFetch: typeof fetch = async (input, init) => {
  const url = new URL(String(input))
  const method = init?.method || 'GET'
  const body = typeof init?.body === 'string' ? JSON.parse(init.body) as unknown : undefined
  requests.push({ url: url.toString(), method, body })

  if (url.hostname === 'redis.test') {
    const requestBody = body as unknown[]
    const isPipeline = Array.isArray(requestBody[0])
    const commands = (isPipeline ? requestBody : [requestBody]) as unknown[][]
    const results = commands.map((command) => {
      const [operation, key, value] = command

      if (String(operation).toUpperCase() === 'GET') {
        return { result: installationCache.get(String(key)) ?? null }
      }

      if (String(operation).toUpperCase() === 'SET') {
        installationCache.set(String(key), String(value))
        return { result: 'OK' }
      }

      if (String(operation).toUpperCase() === 'DEL') {
        installationCache.delete(String(key))
        return { result: 1 }
      }

      throw new Error(`Unexpected Redis command: ${String(operation)}`)
    })

    return Response.json(isPipeline ? results : results[0])
  }

  if (url.hostname !== 'api.github.com') {
    throw new Error(`Unexpected fetch target: ${url.hostname}`)
  }

  if (url.pathname === '/installation/token' && method === 'DELETE') {
    return new Response(null, { status: revokeStatus })
  }

  if (url.pathname.endsWith('/installation') && method === 'GET') {
    return Response.json(
      installationAccountId === null ? { id: 789 } : { id: 789, account: { id: installationAccountId } },
      { status: installationStatus }
    )
  }

  if (url.pathname.endsWith('/access_tokens') && method === 'POST') {
    const bearer = new Headers(init?.headers).get('authorization')?.replace(/^Bearer\s+/i, '')
    assert.ok(bearer)

    const jwt = await jwtVerify(bearer, verificationKey, { issuer: '98765' })
    assert.equal(jwt.protectedHeader.alg, 'RS256')

    const status = tokenStatuses.shift() ?? 201
    if (status !== 201) return Response.json({}, { status })

    return Response.json({
      token: 'ghs_unitTestToken0123456789',
      expires_at: '2030-01-01T00:00:00Z',
      permissions: (body as { permissions: Record<string, string> }).permissions
    })
  }

  if (url.pathname.includes('/contents/')) {
    if (policyResponseOverride !== undefined) {
      return Response.json(policyResponseOverride)
    }
    if (policyContent === null) return Response.json({}, { status: 404 })

    return Response.json({
      type: 'file',
      content: Buffer.from(policyContent).toString('base64'),
      encoding: 'base64'
    })
  }

  throw new Error(`Unexpected GitHub request: ${method} ${url.pathname}`)
}

async function withGitHubMocks<T>(run: () => Promise<T>): Promise<T> {
  const environmentNames = [
    'GITHUB_APP_ID',
    'GITHUB_APP_PRIVATE_KEY',
    'GITHUB_APP_PRIVATE_KEY_BASE64',
    'UPSTASH_REDIS_REST_URL',
    'UPSTASH_REDIS_REST_TOKEN'
  ] as const
  const previousValues = environmentNames.map((name) => [name, process.env[name]] as const)
  const previousFetch = globalThis.fetch

  process.env.GITHUB_APP_ID = '98765'
  process.env.GITHUB_APP_PRIVATE_KEY = privatePem
  delete process.env.GITHUB_APP_PRIVATE_KEY_BASE64
  process.env.UPSTASH_REDIS_REST_URL = 'https://redis.test'
  process.env.UPSTASH_REDIS_REST_TOKEN = 'redis-test-token'
  globalThis.fetch = mockFetch
  resetMockState()

  try {
    return await run()
  } finally {
    globalThis.fetch = previousFetch
    for (const [name, value] of previousValues) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
  }
}

test('mints a repository-scoped token with the requested permissions', async () => {
  await withGitHubMocks(async () => {
    const minted = await mintScopedToken(claims, { contents: 'read' })

    assert.deepEqual(minted, {
      token: 'ghs_unitTestToken0123456789',
      expiresAt: '2030-01-01T00:00:00Z',
      permissions: { contents: 'read' }
    })

    const tokenRequest = requests.find(({ url, method }) => url.includes('/access_tokens') && method === 'POST')
    assert.deepEqual(tokenRequest?.body, {
      repository_ids: [123],
      permissions: { contents: 'read' }
    })
  })
})

test('refreshes a stale cached installation ID after GitHub returns 404', async () => {
  await withGitHubMocks(async () => {
    installationCache.set('gl:inst:123', '111')
    tokenStatuses = [404, 201]

    const minted = await mintScopedToken(claims, { contents: 'read' })

    assert.equal(minted.token, 'ghs_unitTestToken0123456789')
    assert.equal(installationCache.get('gl:inst:123'), '789')
    assert.equal(requests.filter(({ url, method }) => url.includes('/access_tokens') && method === 'POST').length, 2)
  })
})

test('maps an uninstalled repository to a forbidden response', async () => {
  await withGitHubMocks(async () => {
    installationStatus = 404

    await assert.rejects(
      mintScopedToken(claims, { contents: 'read' }),
      (error: unknown) => error instanceof BrokerHttpError && error.status === 403
    )
  })
})

test('maps outdated installation permissions to an actionable response', async () => {
  await withGitHubMocks(async () => {
    tokenStatuses = [422]

    await assert.rejects(
      mintScopedToken(claims, { contents: 'write' }),
      (error: unknown) => error instanceof BrokerHttpError && error.status === 422
    )
  })
})

test('reads the default-branch policy and revokes its temporary token', async () => {
  await withGitHubMocks(async () => {
    policyContent = '{"policies":[]}'

    const policy = await fetchRepoPolicyFile(claims)

    assert.equal(policy, '{"policies":[]}')
    assert.ok(requests.some(({ url, method }) => url.endsWith('/installation/token') && method === 'DELETE'))
  })
})

test('records a failed temporary-token revocation without hiding the policy', async () => {
  await withGitHubMocks(async () => {
    policyContent = '{"policies":[]}'
    revokeStatus = 500
    const previousWarn = console.warn
    const warnings: unknown[][] = []
    console.warn = (...args: unknown[]) => warnings.push(args)

    try {
      assert.equal(await fetchRepoPolicyFile(claims), '{"policies":[]}')
      assert.equal(warnings.length, 1)
    } finally {
      console.warn = previousWarn
    }
  })
})

test('reads the policy only from .github/eggy-token-policy.json', async () => {
  await withGitHubMocks(async () => {
    policyContent = '{"policies":[]}'

    assert.equal(await fetchRepoPolicyFile(claims), '{"policies":[]}')

    const contentRequests = requests.filter(({ url }) => url.includes('/contents/'))
    assert.equal(contentRequests.length, 1)
    assert.ok(contentRequests[0].url.endsWith('/contents/.github/eggy-token-policy.json'))
  })
})

test('reports a missing policy and still revokes the temporary token', async () => {
  await withGitHubMocks(async () => {
    await assert.rejects(
      fetchRepoPolicyFile(claims),
      (error: unknown) => error instanceof BrokerHttpError && error.status === 403 && /eggy-token-policy\.json/.test(error.message)
    )
    assert.ok(requests.some(({ url, method }) => url.endsWith('/installation/token') && method === 'DELETE'))
  })
})

test('rejects an installation that belongs to a different account or lacks account.id', async () => {
  await withGitHubMocks(async () => {
    installationAccountId = 999
    const previousError = console.error
    console.error = () => {}

    try {
      await assert.rejects(
        mintScopedToken(claims, { contents: 'read' }),
        (error: unknown) => error instanceof BrokerHttpError && error.status === 403
      )

      installationAccountId = null
      await assert.rejects(
        mintScopedToken(claims, { contents: 'read' }),
        (error: unknown) => error instanceof BrokerHttpError && error.status === 502
      )
    } finally {
      console.error = previousError
    }
  })
})

test('rejects symlink and directory policy paths while still revoking temporary token', async () => {
  await withGitHubMocks(async () => {
    policyResponseOverride = {
      type: 'file',
      target: 'other.json',
      content: Buffer.from('{"policies":[]}').toString('base64'),
      encoding: 'base64'
    }

    await assert.rejects(
      fetchRepoPolicyFile(claims),
      (error: unknown) => error instanceof BrokerHttpError && error.status === 403 && /symlinks/i.test(error.message)
    )
    assert.ok(requests.some(({ url, method }) => url.endsWith('/installation/token') && method === 'DELETE'))
  })

  await withGitHubMocks(async () => {
    policyResponseOverride = [{ name: 'nested.json', type: 'file' }]

    await assert.rejects(
      fetchRepoPolicyFile(claims),
      (error: unknown) => error instanceof BrokerHttpError && error.status === 403 && /regular file/i.test(error.message)
    )
  })
})
