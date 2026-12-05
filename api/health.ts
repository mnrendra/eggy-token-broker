import { env } from 'node:process'

export const maxDuration = 5;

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

  return Response.json(
    { status: ready ? 'ok' : 'unavailable' },
    { status: ready ? 200 : 503 }
  )
}
