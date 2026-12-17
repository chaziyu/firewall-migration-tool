import test from 'node:test'
import assert from 'node:assert/strict'
import { rowSubtypeId, subtypeFilterTabs, reportSections } from '../../../src/features/report/presentation/sectionGrouping.ts'
import { defaultColumns } from '../../../src/features/report/presentation/columns.ts'

test('Junos policy and NAT filters retain native type and other vendor behaviour', () => {
  const nat = [{ translation_type: 'source' }, { translation_type: 'static' }]
  assert.deepEqual(subtypeFilterTabs('nat', nat, 'juniper_srx').map(tab => tab.id), ['all', 'source', 'static'])
  assert.equal(rowSubtypeId('nat', nat[0], 'juniper_srx'), 'source')
  assert.deepEqual(subtypeFilterTabs('nat', nat, 'fortigate'), [])
  const policy = [{ name: 'p', policy_id: 2, rule_order: 1, policy_scope: 'zone' }]
  assert.equal(rowSubtypeId('policies', policy[0], 'juniper_srx'), 'zone')
  assert.ok(!defaultColumns(policy, 'policies', 'juniper_srx').includes('policy_id'))
  assert.equal(reportSections({ group_inheritance: [] }, {}, 'juniper_srx')[0].label, 'Diagnostics & Coverage')
})
