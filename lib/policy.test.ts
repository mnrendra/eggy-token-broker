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
  jti: 'unique-id',
  expiresAt: 1_900_000_000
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

test('uses a later rule when an earlier rule for the same workflow does not allow the event', () => {
  const policy = parseAndValidatePolicy(JSON.stringify({
    policies: [
      { workflow: 'release.yml', branch: 'main', events: ['push'], permissions: { contents: 'write' } },
      { workflow: 'release.yml', branch: 'main', events: ['workflow_dispatch'], permissions: { contents: 'read' } }
    ]
  }))

  const rule = matchPolicy({ ...claims, eventName: 'workflow_dispatch' }, policy)

  assert.equal(rule.permissions.contents, 'read')
})

test('rejects a workflow on a different branch', () => {
  const policy = parseAndValidatePolicy(validPolicy)

  assert.throws(
    () => matchPolicy({ ...claims, jobWorkflowRef: 'octo/example/.github/workflows/release.yml@refs/heads/feature' }, policy),
    /is not authorized/
  )
})

test('rejects a pull request merge ref even when the workflow name matches', () => {
  const policy = parseAndValidatePolicy(validPolicy)

  assert.throws(
    () => matchPolicy({ ...claims, jobWorkflowRef: 'octo/example/.github/workflows/release.yml@refs/pull/1/merge' }, policy),
    /is not authorized/
  )
})

test('rejects a reusable workflow hosted in another repository', () => {
  const policy = parseAndValidatePolicy(validPolicy)

  assert.throws(
    () => matchPolicy({ ...claims, jobWorkflowRef: 'evil/repo/.github/workflows/release.yml@refs/heads/main' }, policy),
    /is not authorized/
  )
})

test('rejects malformed branch names', () => {
  for (const branch of ['/main', 'main/', 'a..b', 'main branch']) {
    const policy = JSON.stringify({
      policies: [{ workflow: 'release.yml', branch, events: ['push'], permissions: { contents: 'read' } }]
    })

    assert.throws(() => parseAndValidatePolicy(policy), /Invalid branch name/)
  }
})

test('rejects metadata write and prototype keys in permissions', () => {
  const metadataWrite = JSON.stringify({
    policies: [{ workflow: 'release.yml', branch: 'main', events: ['push'], permissions: { metadata: 'write' } }]
  })
  const protoKey = '{"policies":[{"workflow":"release.yml","branch":"main","events":["push"],"permissions":{"__proto__":"write"}}]}'

  assert.throws(() => parseAndValidatePolicy(metadataWrite), /only supports 'read'/)
  assert.throws(() => parseAndValidatePolicy(protoKey), /is not allowed by broker policy/)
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
