import assert from 'node:assert/strict'
import { test } from 'node:test'
import { GET } from './health.js'

const trackedVariables = [
  'GITHUB_APP_ID',
  'GITHUB_APP_PRIVATE_KEY_BASE64',
  'GITHUB_APP_PRIVATE_KEY',
  'OIDC_AUDIENCE',
  'UPSTASH_REDIS_REST_URL',
  'UPSTASH_REDIS_REST_TOKEN',
  'APP_VERSION',
  'DEPLOYMENT_VERSION',
  'VERCEL_ENV',
  'VERCEL_GIT_COMMIT_MESSAGE',
  'VERCEL_GIT_COMMIT_SHA',
  'VERCEL_DEPLOYMENT_ID'
] as const

function withCleanHealthEnv<T>(run: () => T): T {
  const previousValues = trackedVariables.map((name) => [name, process.env[name]] as const)

  try {
    for (const name of trackedVariables) delete process.env[name]
    return run()
  } finally {
    for (const [name, value] of previousValues) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
  }
}

test('reports readiness, release_version, and deployment_version on production Git releases', async () => {
  await withCleanHealthEnv(async () => {
    process.env.GITHUB_APP_ID = '123'
    process.env.GITHUB_APP_PRIVATE_KEY_BASE64 = 'encoded-key'
    process.env.OIDC_AUDIENCE = 'https://broker.example'
    process.env.UPSTASH_REDIS_REST_URL = 'https://redis.example'
    process.env.UPSTASH_REDIS_REST_TOKEN = 'redis-token'
    process.env.VERCEL_ENV = 'production'
    process.env.VERCEL_GIT_COMMIT_MESSAGE = 'release: v0.2.0 (#12)\n\nHardened broker.'
    process.env.VERCEL_GIT_COMMIT_SHA = '2ab9954e11e7c3f341d5043d3dcd012f1b813652'

    const response = GET()

    assert.equal(response.status, 200)
    assert.equal(response.headers.get('content-type'), 'application/json; charset=utf-8')
    assert.equal(response.headers.get('cache-control'), 'no-store, no-cache, must-revalidate, private')
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff')
    assert.deepEqual(await response.json(), {
      status: 'ok',
      release_version: 'v0.2.0',
      deployment_version: 'production-2ab9954'
    })
  })
})

test('reports preview deployment_version and falls back to 0.0.0-development on non-release commits', async () => {
  await withCleanHealthEnv(async () => {
    process.env.VERCEL_ENV = 'preview'
    process.env.VERCEL_GIT_COMMIT_MESSAGE = 'feat: add allowlist support (#14)'
    process.env.VERCEL_GIT_COMMIT_SHA = 'b34df03699376d8b602d48de2fff3dcc0ee0ba36'

    const response = GET()

    assert.equal(response.status, 503)
    assert.deepEqual(await response.json(), {
      status: 'unavailable',
      release_version: '0.0.0-development',
      deployment_version: 'preview-b34df03'
    })
  })
})

test('supports explicit APP_VERSION and VERCEL_DEPLOYMENT_ID on CLI deployments', async () => {
  await withCleanHealthEnv(async () => {
    process.env.GITHUB_APP_ID = '123'
    process.env.GITHUB_APP_PRIVATE_KEY_BASE64 = 'encoded-key'
    process.env.OIDC_AUDIENCE = 'https://broker.example'
    process.env.UPSTASH_REDIS_REST_URL = 'https://redis.example'
    process.env.UPSTASH_REDIS_REST_TOKEN = 'redis-token'
    process.env.APP_VERSION = '1.0.0'
    process.env.VERCEL_ENV = 'production'
    process.env.VERCEL_DEPLOYMENT_ID = 'dpl_xyz987'

    const response = GET()

    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), {
      status: 'ok',
      release_version: 'v1.0.0',
      deployment_version: 'production-dpl_xyz987'
    })
  })
})
