import assert from 'node:assert/strict'
import { test } from 'node:test'
import { BrokerHttpError } from './oidc.js'
import { enforceRateLimits, jtiTtlSeconds } from './store.js'

const rateLimitNames = [
  'RATE_LIMIT_PER_MINUTE',
  'OWNER_RATE_LIMIT_PER_MINUTE',
  'GLOBAL_RATE_LIMIT_PER_MINUTE'
] as const

test('rejects malformed or unsafe rate-limit configuration', async () => {
  const previousValues = rateLimitNames.map((name) => [name, process.env[name]] as const)

  try {
    for (const [name, invalidValue] of [
      ['RATE_LIMIT_PER_MINUTE', 'not-a-number'],
      ['OWNER_RATE_LIMIT_PER_MINUTE', '1.5'],
      ['GLOBAL_RATE_LIMIT_PER_MINUTE', '9007199254740992']
    ] as const) {
      process.env.RATE_LIMIT_PER_MINUTE = '10'
      process.env.OWNER_RATE_LIMIT_PER_MINUTE = '20'
      process.env.GLOBAL_RATE_LIMIT_PER_MINUTE = '200'
      process.env[name] = invalidValue

      await assert.rejects(
        enforceRateLimits('123', '456'),
        (error: unknown) => error instanceof BrokerHttpError && error.status === 503
      )
    }
  } finally {
    for (const [name, value] of previousValues) {
      if (value === undefined) {
        delete process.env[name]
      } else {
        process.env[name] = value
      }
    }
  }
})

test('keeps replay markers until the OIDC token can no longer be accepted', () => {
  const now = 1_000_000

  assert.equal(jtiTtlSeconds(now + 300, now), 360)
  assert.equal(jtiTtlSeconds(now - 30, now), 60)
  assert.equal(jtiTtlSeconds(now + 86_400, now), 3_600)
  assert.equal(jtiTtlSeconds(Number.NaN, now), 60)
})
