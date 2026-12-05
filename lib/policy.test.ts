import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { VerifiedOidcClaims } from './oidc.js'
import { matchPolicy, parseAndValidatePolicy } from './policy.js'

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
  jti: 'unique-id'
}

const validPolicy = JSON.stringify({
  policies: [
    {
      workflow: 'release.yml',
      branch: 'main',
      events: ['push'],
      permissions: { contents: 'read' }
    }
  ]
})

test('matches an allowed workflow reference and event', () => {
  const policy = parseAndValidatePolicy(validPolicy)

  assert.equal(matchPolicy(claims, policy).permissions.contents, 'read')
})

test('rejects a workflow event that is not listed in policy', () => {
  const policy = parseAndValidatePolicy(validPolicy)

  assert.throws(
    () => matchPolicy({ ...claims, eventName: 'pull_request' }, policy),
    /is not permitted/
  )
})

test('rejects permissions outside the broker allowlist', () => {
  const policy = JSON.stringify({
    policies: [
      {
        workflow: 'release.yml',
        branch: 'main',
        events: ['push'],
        permissions: { deployments: 'write' }
      }
    ]
  })

  assert.throws(
    () => parseAndValidatePolicy(policy),
    /is not allowed by broker policy/
  )
})
