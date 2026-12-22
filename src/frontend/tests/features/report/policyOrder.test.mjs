import test from 'node:test'
import assert from 'node:assert/strict'
import { defaultPolicyOrder } from '../../../src/features/report/presentation/policyOrder.ts'
import { tableColumnLabel } from '../../../src/features/report/presentation/columns.ts'

const ids = rows => rows.map(row => row.name ?? row.policy_id)

test('FortiGate uses rule sequence rather than policy ID and does not mutate source rows', () => {
  const rows = [{ policy_id: 21, rule_order: 30 }, { policy_id: 22, rule_order: 19 }, { policy_id: 3, rule_order: 18 }, { policy_id: 19, rule_order: 28 }]
  assert.deepEqual(ids(defaultPolicyOrder(rows, 'policies', 'fortigate')), [3, 22, 19, 21])
  assert.deepEqual(ids(rows), [21, 22, 3, 19])
  assert.equal(tableColumnLabel('rule_order', 'policies'), 'Order')
})

test('FortiGate preserves VDOM block order even when local positions repeat', () => {
  const rows = [{ name: 'root2', vdom: 'root', rule_order: 2 }, { name: 'root1', vdom: 'root', rule_order: 1 }, { name: 'other2', vdom: 'other', rule_order: 2 }, { name: 'other1', vdom: 'other', rule_order: 1 }]
  assert.deepEqual(ids(defaultPolicyOrder(rows, 'policies', 'fortigate')), ['root1', 'root2', 'other1', 'other2'])
})

test('Palo Alto keeps pre/post rulebases and Juniper keeps zone pairs separate', () => {
  for (const [vendor, a, b] of [
    ['palo_alto', { scope: 'dg', rulebase_position: 'pre' }, { scope: 'dg', rulebase_position: 'post' }],
    ['juniper_srx', { scope: 'root', policy_scope: 'zone', source_zones: ['trust'], destination_zones: ['untrust'] }, { scope: 'root', policy_scope: 'zone', source_zones: ['dmz'], destination_zones: ['untrust'] }],
  ]) {
    const rows = [{ ...a, name: 'a2', rule_order: 2 }, { ...a, name: 'a1', rule_order: 1 }, { ...b, name: 'b2', rule_order: 2 }, { ...b, name: 'b1', rule_order: 1 }]
    assert.deepEqual(ids(defaultPolicyOrder(rows, 'policies', vendor)), ['a1', 'a2', 'b1', 'b2'])
  }
})

test('FTD uses position or complete collection order within an ACP; ASA uses ACL sequence', () => {
  const ftd = [{ name: 'b', policy_id: 'acp', collection_order: 2 }, { name: 'a', policy_id: 'acp', collection_order: 1 }]
  assert.deepEqual(ids(defaultPolicyOrder(ftd, 'policies', 'cisco_ftd')), ['a', 'b'])
  const asa = [{ name: 'outside', acl_name: 'outside', source_sequence: 20, policy_id: 1 }, { name: 'outside', acl_name: 'outside', source_sequence: 10, policy_id: 2 }]
  assert.deepEqual(defaultPolicyOrder(asa, 'policies', 'cisco_asa').map(row => row.source_sequence), [10, 20])
})

test('missing or duplicate positions preserve source order rather than inventing precedence', () => {
  const missing = [{ policy_id: 30, rule_order: 3 }, { policy_id: 2 }, { policy_id: 1, rule_order: 1 }]
  const duplicate = [{ policy_id: 3, rule_order: 1 }, { policy_id: 1, rule_order: 1 }]
  assert.deepEqual(defaultPolicyOrder(missing, 'policies', 'fortigate'), missing)
  assert.deepEqual(defaultPolicyOrder(duplicate, 'policies', 'fortigate'), duplicate)
})

test('Check Point keeps inline traversal and non-policy tables are untouched', () => {
  const rows = [{ policy_id: 8, traversal_position: '8' }, { policy_id: 1, traversal_position: '8.1' }, { policy_id: 9, traversal_position: '9' }]
  assert.equal(defaultPolicyOrder(rows, 'policies', 'checkpoint'), rows)
  assert.equal(defaultPolicyOrder(rows, 'addresses', 'fortigate'), rows)
})
