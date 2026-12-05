import type { VerifiedOidcClaims } from './oidc.js'

import { BrokerHttpError } from './oidc.js'

export const POLICY_FILE_PATH = '.github/gh-token-policy.json'

const MAX_POLICY_BYTES = 16_384
const MAX_RULES = 20

// Hard ceiling permission allowed by broker (workflows:write is not allowed).
// The broker will reject any policy that requests permissions outside this set.
const ALLOWED_PERMISSIONS = new Set([
  'contents',
  'pull_requests',
  'issues',
  'actions',
  'metadata'
])

const WORKFLOW_REGEX = /^[A-Za-z0-9_.-]+\.(ya?ml)$/
const BRANCH_REGEX = /^[A-Za-z0-9_./-]+$/
const EVENT_REGEX = /^[a-z_]+$/

export interface DynamicPolicyRule {
  workflow: string
  branch: string
  events: string[]
  permissions: Record<string, 'read' | 'write'>
}

export interface RepoPolicyConfig {
  policies: DynamicPolicyRule[]
}

export function parseAndValidatePolicy(
  rawJson: string
): RepoPolicyConfig {
  if (Buffer.byteLength(rawJson, 'utf8') > MAX_POLICY_BYTES) {
    throw new BrokerHttpError(403, `Policy file exceeds ${MAX_POLICY_BYTES} bytes limit.`)
  }

  let parsed: unknown

  try {
    parsed = JSON.parse(rawJson)
  } catch {
    throw new BrokerHttpError(403, `Invalid JSON in ${POLICY_FILE_PATH}.`)
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    !Array.isArray((parsed as { policies?: unknown }).policies)
  ) {
    throw new BrokerHttpError(403, `Policy file must contain a 'policies' array.`)
  }

  const rawRules = (parsed as { policies: unknown[] }).policies

  if (rawRules.length === 0 || rawRules.length > MAX_RULES) {
    throw new BrokerHttpError(403, `Policy must define between 1 and ${MAX_RULES} rules.`)
  }

  const policies: DynamicPolicyRule[] = rawRules.map((item, idx) => {
    if (!item || typeof item !== 'object') {
      throw new BrokerHttpError(403, `Policy rule #${idx + 1} is invalid.`)
    }

    const { workflow, branch, events, permissions } = item as Record<string, unknown>

    if (typeof workflow !== 'string' || !WORKFLOW_REGEX.test(workflow)) {
      throw new BrokerHttpError(403, `Invalid workflow filename in policy rule #${idx + 1}.`)
    }

    if (typeof branch !== 'string' || !BRANCH_REGEX.test(branch) || branch.includes('..')) {
      throw new BrokerHttpError(403, `Invalid branch name in policy rule #${idx + 1}.`)
    }

    if (
      !Array.isArray(events) ||
      events.length === 0 ||
      !events.every((e) => typeof e === 'string' && EVENT_REGEX.test(e))
    ) {
      throw new BrokerHttpError(403, `Invalid events array in policy rule #${idx + 1}.`)
    }

    if (!permissions || typeof permissions !== 'object' || Array.isArray(permissions)) {
      throw new BrokerHttpError(403, `Invalid permissions object in policy rule #${idx + 1}.`)
    }

    const validatedPerms: Record<string, 'read' | 'write'> = {}

    for (const [key, level] of Object.entries(permissions as Record<string, unknown>)) {
      if (!ALLOWED_PERMISSIONS.has(key)) {
        throw new BrokerHttpError(403, `Permission '${key}' is not allowed by broker policy.`)
      }

      if (level !== 'read' && level !== 'write') {
        throw new BrokerHttpError(403, `Permission '${key}' must be 'read' or 'write'.`)
      }

      if (key === 'metadata' && level !== 'read') {
        throw new BrokerHttpError(403, `Permission 'metadata' only supports 'read'.`)
      }

      validatedPerms[key] = level
    }

    if (Object.keys(validatedPerms).length === 0) {
      throw new BrokerHttpError(403, `Policy rule #${idx + 1} must request at least one permission.`)
    }

    return {
      workflow,
      branch,
      events: events as string[],
      permissions: validatedPerms
    }
  })

  return { policies }
}

export function matchPolicy(
  claims: VerifiedOidcClaims,
  config: RepoPolicyConfig
): DynamicPolicyRule {
  for (const rule of config.policies) {
    const expectedRef = `${claims.repository}/.github/workflows/${rule.workflow}@refs/heads/${rule.branch}`

    if (claims.jobWorkflowRef === expectedRef) {
      if (!rule.events.includes(claims.eventName)) {
        throw new BrokerHttpError(
          403,
          `Event '${claims.eventName}' is not permitted for ${rule.workflow} in ${POLICY_FILE_PATH}.`
        )
      }

      return rule
    }
  }

  throw new BrokerHttpError(
    403,
    `Workflow ref '${claims.jobWorkflowRef}' is not authorized by ${POLICY_FILE_PATH}.`
  )
}
