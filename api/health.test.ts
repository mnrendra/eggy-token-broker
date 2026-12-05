import assert from 'node:assert/strict'
import { test } from 'node:test'
import { GET } from './health.js'

const requiredVariables = [
  'GITHUB_APP_ID',
  'GITHUB_APP_PRIVATE_KEY_BASE64',
  'GITHUB_APP_PRIVATE_KEY',
  'OIDC_AUDIENCE',
  'UPSTASH_REDIS_REST_URL',
  'UPSTASH_REDIS_REST_TOKEN'
] as const

test('reports readiness when all required configuration is present', () => {
  const previousValues = requiredVariables.map((name) => [name, process.env[name]] as const)

  try {
    process.env.GITHUB_APP_ID = '123'
    process.env.GITHUB_APP_PRIVATE_KEY_BASE64 = 'encoded-key'
    process.env.GITHUB_APP_PRIVATE_KEY = ''
    process.env.OIDC_AUDIENCE = 'https://broker.example'
    process.env.UPSTASH_REDIS_REST_URL = 'https://redis.example'
    process.env.UPSTASH_REDIS_REST_TOKEN = 'redis-token'

    const response = GET()

    assert.equal(response.status, 200)
    assert.deepEqual(response.headers.get('content-type'), 'application/json')
  } finally {
    for (const [name, value] of previousValues) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
  }
})

test('reports unavailable when required configuration is missing', async () => {
  const previousValues = requiredVariables.map((name) => [name, process.env[name]] as const)

  try {
    for (const name of requiredVariables) delete process.env[name]

    const response = GET()

    assert.equal(response.status, 503)
    assert.deepEqual(await response.json(), { status: 'unavailable' })
  } finally {
    for (const [name, value] of previousValues) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
  }
})
