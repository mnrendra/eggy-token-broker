import { env } from 'node:process'

export const maxDuration = 5

const DEFAULT_RELEASE_VERSION = '0.0.0-development'
const SEMVER_PART = '(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)(?:-(?:alpha|beta|rc)\\.(?:0|[1-9]\\d*))?'
const APP_VERSION_RE = new RegExp(`^v?(${SEMVER_PART})$`)
const RELEASE_SUBJECT_RE = new RegExp(`^release:\\s+v(${SEMVER_PART})(?:\\s*\\(#\\d+\\))?$`)
const COMMIT_SHA_RE = /^[0-9a-f]{7,40}$/i
const DEPLOYMENT_ID_RE = /^[A-Za-z0-9_-]{1,64}$/
const DEPLOYMENT_VERSION_RE = /^[A-Za-z0-9._+-]{1,64}$/
const VALID_ENVS = new Set(['production', 'preview', 'development'])

const NO_STORE_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store, no-cache, must-revalidate, private',
  Pragma: 'no-cache',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer'
}

export function resolveReleaseVersion(environment: NodeJS.ProcessEnv = env): string {
  const explicit = environment.APP_VERSION?.trim()
  if (explicit && explicit.length <= 64) {
    const match = explicit.match(APP_VERSION_RE)
    if (match?.[1]) return `v${match[1]}`
  }

  const rawMessage = environment.VERCEL_GIT_COMMIT_MESSAGE
  if (rawMessage) {
    const subject = rawMessage.split(/\r?\n/, 1)[0]?.trim() || ''
    if (subject.length <= 256) {
      const match = subject.match(RELEASE_SUBJECT_RE)
      if (match?.[1]) return `v${match[1]}`
    }
  }

  return DEFAULT_RELEASE_VERSION
}

export function resolveDeploymentVersion(environment: NodeJS.ProcessEnv = env): string {
  const explicit = environment.DEPLOYMENT_VERSION?.trim()
  if (explicit && DEPLOYMENT_VERSION_RE.test(explicit)) {
    return explicit
  }

  const rawEnv = environment.VERCEL_ENV?.trim().toLowerCase() || ''
  const targetEnv = VALID_ENVS.has(rawEnv) ? rawEnv : 'development'

  const rawSha = environment.VERCEL_GIT_COMMIT_SHA?.trim() || ''
  if (COMMIT_SHA_RE.test(rawSha)) {
    return `${targetEnv}-${rawSha.slice(0, 7).toLowerCase()}`
  }

  const rawDeployId = environment.VERCEL_DEPLOYMENT_ID?.trim() || ''
  if (DEPLOYMENT_ID_RE.test(rawDeployId)) {
    return `${targetEnv}-${rawDeployId}`
  }

  return targetEnv
}

export function GET(): Response {
  const ready = Boolean(
    env.GITHUB_APP_ID && (
      env.GITHUB_APP_PRIVATE_KEY_BASE64 ||
      env.GITHUB_APP_PRIVATE_KEY
    ) &&
    env.OIDC_AUDIENCE &&
    env.UPSTASH_REDIS_REST_URL &&
    env.UPSTASH_REDIS_REST_TOKEN
  )

  return new Response(
    JSON.stringify({
      status: ready ? 'ok' : 'unavailable',
      release_version: resolveReleaseVersion(env),
      deployment_version: resolveDeploymentVersion(env)
    }),
    { status: ready ? 200 : 503, headers: NO_STORE_HEADERS }
  )
}
