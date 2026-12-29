import test from 'node:test'
import assert from 'node:assert/strict'
import { applicationIdentification } from '../../../src/features/report/presentation/applicationPresentation.ts'
import { reportSections } from '../../../src/features/report/presentation/sectionGrouping.ts'
import { defaultColumns, tableColumnLabel } from '../../../src/features/report/presentation/columns.ts'
import { objectCategory } from '../../../src/features/report/objects/objectTypes.ts'

test('PAN applications use parsed identification and keep their navigation identity', () => {
  const app = { name: 'ESP-custom', object_id: 'app-1', category: 'networking', default: { 'ident-by-ip-protocol': '50' } }
  const groups = reportSections({ applications: [app], custom_applications: [app], application_groups: [{ name: 'group' }] }, {}, 'palo_alto')
  assert.equal(groups.some(group => group.label === 'Other Configurations'), false)
  const objects = groups.find(group => group.label === 'Objects')
  assert.deepEqual(objects.subsections.map(section => section.key), ['applications', 'application_groups'])
  const rows = objects.subsections[0].rows
  assert.equal(rows[0].object_id, 'app-1')
  assert.equal(rows[0].identification, 'IP protocol')
  assert.equal(rows[0].protocol_port, '50')
  assert.deepEqual(defaultColumns(rows, 'applications', 'palo_alto'), ['name', 'category', 'identification', 'protocol_port'])
  assert.equal(tableColumnLabel('protocol_port', 'applications', 'palo_alto'), 'Protocol / Port')
})

test('identification preserves zero and ports without inferring from names', () => {
  assert.deepEqual(applicationIdentification({ default: { 'ident-by-ip-protocol': 0 } }), { identification: 'IP protocol', protocol_port: '0' })
  assert.deepEqual(applicationIdentification({ default: { port: { member: ['tcp/7443', 'udp/7443'] } } }),
    { identification: 'Port', protocol_port: 'tcp/7443, udp/7443' })
  assert.deepEqual(applicationIdentification({ name: 'ESP-custom' }), { identification: null, protocol_port: null })
  assert.deepEqual(applicationIdentification({ signature: { entry: { name: 'match' } } }), { identification: 'Signature', protocol_port: null })
})

test('custom-only reports remain visible and application control stays in security profiles', () => {
  const groups = reportSections({ custom_applications: [{ name: 'custom' }], application_lists: [{ name: 'control' }] }, {}, 'palo_alto')
  assert.equal(groups.find(group => group.label === 'Objects').subsections[0].key, 'custom_applications')
  assert.equal(groups.find(group => group.label === 'Security Profiles').subsections[0].key, 'application_lists')
  assert.equal(objectCategory('services', 'juniper_srx'), 'Application Objects')
  assert.equal(objectCategory('application_filters'), 'Application Objects')
})
