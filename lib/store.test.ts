import assert from 'node:assert/strict'
import { test } from 'node:test'
import { BrokerHttpError } from './oidc.js'
import { assertNotBlocked, enforceRateLimits, jtiTtlSeconds } from './store.js'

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

test('enforces optional ALLOWED_OWNER_IDS and ALLOWED_REPO_IDS before touching Redis', async () => {
  const prevAllowedOwners = process.env.ALLOWED_OWNER_IDS
  const prevAllowedRepos = process.env.ALLOWED_REPO_IDS

  try {
    process.env.ALLOWED_OWNER_IDS = '456, 789'
    await assert.rejects(
      assertNotBlocked('123', '999'),
      (err: unknown) => err instanceof BrokerHttpError && err.status === 403 && /owner is not in broker allowlist/.test(err.message)
    )

    process.env.ALLOWED_REPO_IDS = '123'
    await assert.rejects(
      assertNotBlocked('555', '456'),
      (err: unknown) => err instanceof BrokerHttpError && err.status === 403 && /Repository is not in broker allowlist/.test(err.message)
    )
  } finally {
    if (prevAllowedOwners === undefined) delete process.env.ALLOWED_OWNER_IDS
    else process.env.ALLOWED_OWNER_IDS = prevAllowedOwners
    if (prevAllowedRepos === undefined) delete process.env.ALLOWED_REPO_IDS
    else process.env.ALLOWED_REPO_IDS = prevAllowedRepos
  }
})
