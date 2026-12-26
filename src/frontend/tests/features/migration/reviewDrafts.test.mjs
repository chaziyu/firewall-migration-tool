import test from 'node:test'
import assert from 'node:assert/strict'
import { draftDependencies, readyConfigurationKeys, readyDecisionKeys } from '../../../src/features/migration/reviewDrafts.ts'

test('blocked dependencies propagate without excluding unrelated objects', () => {
  const rows = [
    { decision_key: 'scope', status: 'READY', dependencies: [], approved: true },
    { decision_key: 'port', status: 'NEEDS_INPUT', dependencies: ['scope'] },
    { decision_key: 'vlan', status: 'READY', dependencies: ['port'] },
    { group_key: 'route', status: 'READY', dependencies: ['vlan', 'scope'] },
    { group_key: 'address', status: 'READY', dependencies: ['scope'] },
    { group_key: 'unknown', status: 'READY', dependencies: ['missing'] },
  ]
  const original = structuredClone(rows)
  assert.deepEqual(readyConfigurationKeys(rows), ['address'])
  assert.deepEqual(readyDecisionKeys(rows), [])
  assert.deepEqual(draftDependencies(rows, ['route']), ['route', 'vlan', 'port'])
  assert.deepEqual(draftDependencies(rows, ['address']), ['address'])
  assert.deepEqual(rows, original)
})

test('selection includes ready prerequisites and excludes previously approved groups', () => {
  const rows = [
    { decision_key: 'vsys', status: 'READY', dependencies: [] },
    { group_key: 'item:a', item_key: 'a', status: 'READY', dependencies: ['vsys'] },
    { group_key: 'item:b', item_key: 'b', status: 'READY', dependencies: ['item:a'] },
  ]
  assert.deepEqual(readyConfigurationKeys(rows), ['item:a', 'item:b'])
  assert.deepEqual(readyDecisionKeys(rows), ['vsys'])
  assert.deepEqual(draftDependencies(rows, ['item:b']), ['item:b', 'item:a', 'vsys'])
  assert.deepEqual(draftDependencies(rows, ['item:b'], ['a']), ['item:b'])
  assert.deepEqual(readyConfigurationKeys(rows, ['a']), ['item:b'])
})

test('large approval dependency traversal is bounded and deterministic', () => {
  const rows = Array.from({ length: 10000 }, (_, i) => ({
    group_key: 'item:' + i, status: 'READY', dependencies: i ? ['item:' + (i - 1)] : [],
  }))
  assert.equal(readyConfigurationKeys(rows).length, rows.length)
  assert.equal(draftDependencies(rows, ['item:9999']).length, rows.length)
})
