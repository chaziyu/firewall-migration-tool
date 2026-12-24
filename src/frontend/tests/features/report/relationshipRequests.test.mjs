import assert from 'node:assert/strict'
import test from 'node:test'
import { createHookHarness, loadCjs } from '../../support/testHelpers.mjs'

test('relationship requests are lazy, section/source-bound, cancellable and retryable', async () => {
  const harness = createHookHarness()
  const { useRelationshipEvidence } = loadCjs('../src/features/report/relationships/useRelationshipEvidence.ts', { react: harness.hooks })
  const requests = []
  const load = (vendor, source, section, id, signal) => new Promise((resolve, reject) => requests.push({ vendor, source, section, id, signal, resolve, reject }))
  let source = { source_digest: 'a' }, section = 'policies', enabled = false
  const render = () => {
    harness.resetCursor()
    const result = useRelationshipEvidence(enabled, 'fortigate', source, section, 'id', load)
    harness.flushEffects()
    return result
  }
  render()
  assert.equal(requests.length, 0)
  enabled = true
  assert.equal(render().loading, true)
  assert.equal(requests.length, 1)
  section = 'routes'
  render()
  assert.equal(requests[0].signal.aborted, true)
  requests[0].resolve({ edges: ['stale'] })
  await Promise.resolve()
  assert.equal(render().data, undefined)
  requests[1].resolve({ edges: ['current'] })
  await Promise.resolve()
  assert.deepEqual(render().data, { edges: ['current'] })
  source = { source_digest: 'b' }
  assert.equal(render().data, undefined)
  requests[2].reject(new Error('failed'))
  await Promise.resolve()
  await Promise.resolve()
  const failed = render()
  assert.equal(failed.error, 'failed')
  failed.retry()
  assert.equal(render().loading, true)
  assert.equal(requests.length, 4)
  enabled = false
  render()
  assert.equal(requests[3].signal.aborted, true)
})
