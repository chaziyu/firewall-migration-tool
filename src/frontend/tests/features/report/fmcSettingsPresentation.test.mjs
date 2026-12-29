import test from 'node:test'
import assert from 'node:assert/strict'
import { loadCjs } from '../../support/testHelpers.mjs'

const { entityTables, maskToPrefix, settingsItems, settingsTab, settingValue } = loadCjs('../src/features/report/fmcSettingsPresentation.ts', {})

test('settings preserve false, zero, unknown references and duration qualifiers', () => {
  assert.equal(settingValue(false, 'enabled'), 'Disabled')
  assert.equal(settingValue(true, 'snort_engine'), 'Snort 3')
  assert.equal(settingValue(false, 'snort_engine'), 'Snort 3 disabled')
  assert.equal(settingValue([false], 'enabled'), 'Disabled')
  assert.equal(settingValue(0), '0')
  assert.equal(settingValue(null), 'Unverified')
  assert.equal(settingValue('opaque-id', 'reference'), 'Unresolved reference')
  assert.equal(settingValue({ name: 'Interface', status: 'Resolved' }, 'reference'), 'Interface')
  assert.equal(settingValue('1:00:00', 'duration'), '01:00:00')
  assert.equal(settingsTab('SNMP'), 'SNMP')
  assert.equal(settingsTab('DNS & NTP'), 'Settings')
})

test('link fields group only in the same source context without overwriting conflicts', () => {
  const link = (field, value, context = 'revision:1') => ({
    source_plane: 'vms', source_refs: [{ source_context: context }],
    presentation: { entity: 'failover_link', fields: { link: 'LAN', [field]: value } },
  })
  const items = settingsItems([link('active_ip', 'a'), link('standby_ip', 'b'), link('active_ip', 'c'),
    link('mask', 'm'), link('active_ip', 'd', 'revision:2')])
  assert.equal(items.length, 4)
  assert.deepEqual(items[0].fields, { link: 'LAN', active_ip: 'a', standby_ip: 'b' })
  assert.equal(items[0].row.source_refs.length, 2)
  assert.equal(items[1].fields.active_ip, 'c')
})

test('contiguous IPv4 masks format as CIDR prefixes while leaving non-contiguous values intact', () => {
  assert.equal(maskToPrefix('255.255.255.252'), '/30')
  assert.equal(maskToPrefix('255.255.255.0'), '/24')
  assert.equal(maskToPrefix('/28'), '/28')
  assert.equal(maskToPrefix('255.0.255.0'), '255.0.255.0')
})

test('message overrides reconcile matching observations and preserve conflicts', () => {
  const msg = (id, suppressed, plane, ref) => ({
    source_plane: plane, source_refs: [ref],
    presentation: { entity: 'message_override', fields: { message_id: id, suppressed } },
  })
  const items = settingsItems([
    msg('106023', true, 'fmc-backup-lina', { line: 10 }),
    msg('106023', true, 'fmc-backup-vms', { row: 3 }),
    msg('302013', true, 'fmc-backup-lina', { line: 11 }),
    msg('302013', false, 'fmc-backup-vms', { row: 4 }),
  ])
  assert.equal(items.length, 3)
  assert.equal(items[0].row.agreement, 'Candidate match — applicability unverified')
  assert.equal(items[0].row.source_refs.length, 2)
  assert.equal(items[1].row.agreement, 'Conflict')
  assert.equal(items[2].row.agreement, 'Conflict')
})

test('default hidden columns hide redundant provenance while keeping core columns visible', () => {
  assert.ok(entityTables.failover_link.defaultHidden.includes('source'))
  assert.ok(entityTables.access_logging.defaultHidden.includes('syslogServer'))
  assert.ok(entityTables.snmp_host.defaultHidden.includes('udp_port'))
})
