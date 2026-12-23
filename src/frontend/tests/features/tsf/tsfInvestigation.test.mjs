import test from 'node:test'
import assert from 'node:assert/strict'
import { createHookHarness, loadCjs } from '../../support/testHelpers.mjs'

test('evidence is keyed by source range, bounded, and isolated to a workspace', () => {
  const harness = createHookHarness()
  const mod = loadCjs('../src/features/tsf/hooks/useTsfInvestigation.ts', { react: harness.hooks })
  const render = () => { harness.resetCursor(); return mod.useTsfInvestigation() }
  const row = { File: 'logs/gp.txt', Line: 3, EndLine: 6, Text: 'event', Context: 'context' }
  render().toggleEvidence(row)
  render().setSummary('case notes')
  render().toggleEvidence({ ...row, Line: 8, EndLine: 9 })
  assert.equal(render().evidence.length, 2)
  render().toggleEvidence({ ...row, Text: 'new search' })
  assert.equal(render().evidence[0].Line, 8)
  for (let i = 10; i < 230; i++) render().toggleEvidence({ ...row, Line: i, EndLine: i })
  assert.equal(render().evidence.length, mod.MAX_EVIDENCE_ITEMS)
  assert.equal(render().summary, 'case notes')
  const fresh = createHookHarness()
  const isolated = loadCjs('../src/features/tsf/hooks/useTsfInvestigation.ts', { react: fresh.hooks })
  assert.deepEqual(isolated.useTsfInvestigation().evidence, [])
})
