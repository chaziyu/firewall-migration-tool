import test from 'node:test'
import assert from 'node:assert/strict'
import { reportSections } from '../../../src/features/report/presentation/sectionGrouping.ts'
import { defaultColumns, fieldLabel, rowColumns } from '../../../src/features/report/presentation/columns.ts'

test('Check Point routing scope is visible and advanced bond settings remain selectable', () => {
  const row = { routing_instance: 'example', mtu: 1500, bond_mode: 'active-backup' }
  for (const section of ['interfaces', 'interface_topology', 'routes']) {
    const columns = defaultColumns([row], section, 'checkpoint')
    assert.ok(columns.includes('routing_instance'))
    if (section !== 'routes') {
      const available = rowColumns([row], section, 'checkpoint')
      assert.ok(available.includes('mtu') && available.includes('bond_mode'))
      assert.ok(!columns.includes('mtu') && !columns.includes('bond_mode'))
    }
  }
})

test('Check Point security policy evidence is grouped and displays ordering status', () => {
  const sections = {
    https_inspection_rules: [{ name: 'HTTPS', action: 'Inspect', site_categories: ['Category'], backup_ordering: 'unverified' }],
    implied_rules: [{ name: 'Implied', position_code: '17', backup_ordering: 'unverified' }],
    mobile_access_rules: [{ name: 'Mobile', policy_kind: 'mobile-profile', backup_ordering: 'unverified' }],
  }
  const group = reportSections(sections, {}, 'checkpoint').find(item => item.label === 'Policies & NAT')
  assert.deepEqual(group.subsections.map(item => item.key), Object.keys(sections))
  assert.ok(defaultColumns(sections.https_inspection_rules, 'https_inspection_rules', 'checkpoint').includes('site_categories'))
  assert.ok(defaultColumns(sections.implied_rules, 'implied_rules', 'checkpoint').includes('position_code'))
  assert.ok(defaultColumns(sections.mobile_access_rules, 'mobile_access_rules', 'checkpoint').includes('policy_kind'))
  assert.equal(fieldLabel('backup_ordering'), 'Backup ordering')
})

test('Check Point access rules show captive portal when configured', () => {
  const rows = [{ name: 'Rule', backup_captive_portal_enabled: false }, { name: 'Portal', backup_captive_portal_enabled: true }]
  assert.ok(defaultColumns(rows, 'access_rules', 'checkpoint').includes('backup_captive_portal_enabled'))
  assert.ok(!defaultColumns(rows.slice(0, 1), 'access_rules', 'checkpoint').includes('backup_captive_portal_enabled'))
  assert.ok(rowColumns(rows, 'access_rules', 'checkpoint').includes('backup_captive_portal_enabled'))
})
