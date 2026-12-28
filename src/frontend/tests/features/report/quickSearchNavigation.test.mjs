import assert from 'node:assert/strict'
import test from 'node:test'
import { loadCjs } from '../../support/testHelpers.mjs'

const { isQuickSearchTarget, matchesReportTarget } = loadCjs(
  '../src/features/report/quickSearchNavigation.ts', {},
)

test('Cisco search navigation matches stable report identities only', () => {
  assert.equal(isQuickSearchTarget({ section: 'policies', id: 'rule-1' }), true)
  assert.equal(isQuickSearchTarget({ section: 'policies', id: '' }), false)
  assert.equal(matchesReportTarget({ rule_id: 'rule-1' }, 'rule-1', 'cisco_ftd'), true)
  assert.equal(matchesReportTarget({ source_ids: ['a', 'b'] }, 'b', 'cisco_ftd'), true)
  assert.equal(matchesReportTarget({ name: 'rule-1' }, 'rule-1', 'cisco_ftd'), false)
  assert.equal(matchesReportTarget({ source_id: 'rule-1' }, 'rule-1', 'fortigate'), false)
})
