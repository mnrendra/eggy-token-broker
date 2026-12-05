import { Redis } from '@upstash/redis'
import { BrokerHttpError } from './oidc.js'

let redisClient: Redis | null = null

function getRedis(): Redis {
  if (redisClient) return redisClient

  const url = process.env.UPSTASH_REDIS_REST_URL?.trim()
  const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim()

  if (!url || !token) {
    throw new BrokerHttpError(503, 'Broker security store is unavailable (fail-closed).')
  }

  redisClient = new Redis({ url, token })

  return redisClient
}

function parseCsvSet(
  value: string | undefined
): Set<string> {
  return new Set(
    (value || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  )
}

function parseRateLimit(
  name: string,
  defaultValue: number
): number {
  const raw = process.env[name]?.trim()

  if (!raw) return defaultValue

  const value = Number(raw)

  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < 1) {
    throw new BrokerHttpError(503, `Broker rate-limit configuration '${name}' must be a positive integer.`)
  }

  return value
}

export async function assertNotBlocked(
  repoId: string,
  ownerId: string
): Promise<void> {
  if (parseCsvSet(process.env.BLOCKED_REPO_IDS).has(repoId)) {
    throw new BrokerHttpError(403, 'Repository is blocked by broker policy.')
  }

  if (parseCsvSet(process.env.BLOCKED_OWNER_IDS).has(ownerId)) {
    throw new BrokerHttpError(403, 'Repository owner is blocked by broker policy.')
  }

  const redis = getRedis()

  const [repoBlocked, ownerBlocked] = await Promise.all([
    redis.sismember('gl:blocked:repos', repoId),
    redis.sismember('gl:blocked:owners', ownerId),
  ])

  if (repoBlocked === 1 || ownerBlocked === 1) {
    throw new BrokerHttpError(403, 'Access denied by broker blocklist.')
  }
}

export async function consumeOidcJti(
  jti: string
): Promise<void> {
  const redis = getRedis()

  const stored = await redis.set(`gl:jti:${jti}`, '1', { nx: true, ex: 360 })

  if (stored !== 'OK') {
    throw new BrokerHttpError(401, 'OIDC token replay detected.')
  }
}

export async function enforceRateLimits(
  repoId: string,
  ownerId: string
): Promise<void> {
  const repoLimit = parseRateLimit('RATE_LIMIT_PER_MINUTE', 10)
  const ownerLimit = parseRateLimit('OWNER_RATE_LIMIT_PER_MINUTE', 20)
  const globalLimit = parseRateLimit('GLOBAL_RATE_LIMIT_PER_MINUTE', 200)

  const minuteBucket = Math.floor(Date.now() / 60_000)
  const repoKey = `gl:rl:repo:${repoId}:${minuteBucket}`
  const ownerKey = `gl:rl:owner:${ownerId}:${minuteBucket}`
  const globalKey = `gl:rl:global:${minuteBucket}`

  const redis = getRedis()
  const pipe = redis.pipeline()

  pipe.incr(repoKey)
  pipe.expire(repoKey, 65)
  pipe.incr(ownerKey)
  pipe.expire(ownerKey, 65)
  pipe.incr(globalKey)
  pipe.expire(globalKey, 65)

  const results = await pipe.exec<number[]>()

  const repoCount = Number(results[0])
  const ownerCount = Number(results[2])
  const globalCount = Number(results[4])

  if (globalCount > globalLimit) {
    throw new BrokerHttpError(503, 'Broker global circuit breaker active. Retry next minute.')
  }

  if (ownerCount > ownerLimit) {
    throw new BrokerHttpError(429, 'Account/organization rate limit exceeded. Retry next minute.')
  }

  if (repoCount > repoLimit) {
    throw new BrokerHttpError(429, 'Repository rate limit exceeded. Retry next minute.')
  }
}

export async function getCachedInstallationId(
  repoId: string
): Promise<number | null> {
  const redis = getRedis()

  const val = await redis.get<number | string>(`gl:inst:${repoId}`)

  if (val === null || val === undefined) return null

  const parsed = Number(val)

  return Number.isFinite(parsed) ? parsed : null
}

export async function setCachedInstallationId(
  repoId: string,
  installationId: number
): Promise<void> {
  const redis = getRedis()

  await redis.set(`gl:inst:${repoId}`, installationId, { ex: 900 })
}

export async function invalidateCachedInstallationId(
  repoId: string
): Promise<void> {
  const redis = getRedis()

  await redis.del(`gl:inst:${repoId}`)
}
