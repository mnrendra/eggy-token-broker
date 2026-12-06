import type { VerifiedOidcClaims } from './oidc.js'

import { BrokerHttpError } from './oidc.js'

export const POLICY_FILE_PATH = '.github/eggy-token-policy.json'

const MAX_POLICY_BYTES = 16_384
const MAX_RULES = 20
const MAX_EVENTS_PER_RULE = 20

// Hard ceiling permission allowed by broker (workflows:write is not allowed).
// The broker will reject any policy that requests permissions outside this set.
const ALLOWED_PERMISSIONS = new Set([
  'contents',
  'pull_requests',
  'issues',
  'actions',
  'metadata'
])

const WORKFLOW_REGEX = /^[A-Za-z0-9_.-]{1,100}\.(ya?ml)$/
const BRANCH_REGEX = /^[A-Za-z0-9_./-]{1,255}$/
const EVENT_REGEX = /^[a-z_]{1,64}$/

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
    throw new BrokerHttpError(403, `Invalid JSON in repository policy file.`)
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

    if (
      typeof branch !== 'string' ||
      !BRANCH_REGEX.test(branch) ||
      branch.includes('..') ||
      branch.startsWith('/') ||
      branch.endsWith('/')
    ) {
      throw new BrokerHttpError(403, `Invalid branch name in policy rule #${idx + 1}.`)
    }

    if (
      !Array.isArray(events) ||
      events.length === 0 ||
      events.length > MAX_EVENTS_PER_RULE ||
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
      events: [...new Set(events as string[])],
      permissions: validatedPerms
    }
  })

  return { policies }
}

/**
 * Fast claim-level pre-check before minting any temporary GitHub token:
 * only in-repository workflows running on a branch ref (`@refs/heads/<branch>`)
 * can ever match a repository policy rule.
 */
export function assertCandidateWorkflowRef(
  claims: VerifiedOidcClaims
): void {
  const prefix = `${claims.repository}/.github/workflows/`
  if (!claims.jobWorkflowRef.startsWith(prefix)) {
    throw new BrokerHttpError(
      403,
      `Workflow ref '${claims.jobWorkflowRef}' is not authorized by the repository policy.`
    )
  }

  const remainder = claims.jobWorkflowRef.slice(prefix.length)
  const atHeadsIdx = remainder.indexOf('@refs/heads/')
  if (atHeadsIdx <= 0) {
    throw new BrokerHttpError(
      403,
      `Workflow ref '${claims.jobWorkflowRef}' is not authorized by the repository policy.`
    )
  }

  const workflow = remainder.slice(0, atHeadsIdx)
  const branch = remainder.slice(atHeadsIdx + '@refs/heads/'.length)
  if (
    !WORKFLOW_REGEX.test(workflow) ||
    !BRANCH_REGEX.test(branch) ||
    branch.includes('..') ||
    branch.startsWith('/') ||
    branch.endsWith('/')
  ) {
    throw new BrokerHttpError(
      403,
      `Workflow ref '${claims.jobWorkflowRef}' is not authorized by the repository policy.`
    )
  }
}

export function matchPolicy(
  claims: VerifiedOidcClaims,
  config: RepoPolicyConfig
): DynamicPolicyRule {
  let workflowMatched = false

  // Several rules may target the same workflow/branch with different events
  // (and permissions). The first rule matching workflow, branch AND event wins.
  for (const rule of config.policies) {
    const expectedRef = `${claims.repository}/.github/workflows/${rule.workflow}@refs/heads/${rule.branch}`

    if (claims.jobWorkflowRef !== expectedRef) continue

    workflowMatched = true

    if (rule.events.includes(claims.eventName)) {
      return rule
    }
  }

  if (workflowMatched) {
    throw new BrokerHttpError(
      403,
      `Event '${claims.eventName}' is not permitted for this workflow by the repository policy.`
    )
  }

  throw new BrokerHttpError(
    403,
    `Workflow ref '${claims.jobWorkflowRef}' is not authorized by the repository policy.`
  )
}
