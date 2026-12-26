import assert from 'node:assert/strict'
import test from 'node:test'
import { natMappings, policyRelationshipModel, supportsPolicyRelationships } from '../../../src/features/report/relationships/policyModel.ts'

test('PAN-OS combined NAT keeps source and destination branches separate', () => {
  const mappings = natMappings('palo_alto', 'nat', {
    source: ['LAN'], destination: ['Public'], source_translation: { translated_addresses: ['POOL'] },
    destination_translation: { translated_address: 'SERVER', translated_port: '8443' },
  })
  assert.deepEqual(mappings.map(m => [m.original, m.translated]), [['LAN', 'POOL'], ['Public', 'SERVER']])
  assert.match(mappings[1].detail, /8443/)
})
test('FG VIP uses only configured mapping and preserves port details', () => {
  const [m] = natMappings('fortigate', 'vips', { extip: '203.0.113.10', mappedip: ['192.0.2.4'], extport: '443', mappedport: '8443' })
  assert.equal(m.original, '203.0.113.10')
  assert.equal(m.translated, '192.0.2.4')
  assert.match(m.detail, /External port: 443/)
})
test('relationship evidence does not create navigable ambiguous targets', () => {
  const model = policyRelationshipModel('fortigate', 'policies', { name: 'P', review: ['Existing finding'] }, [
    { source_id: 'p', category: 'Addresses', field: 'dstaddr', name: 'VIP', status: 'ambiguous', target: { id: 'x', section: 'vips' } },
    { source_id: 'p', category: 'Addresses', field: 'srcaddr', name: 'LAN', status: 'resolved', target: { id: 'y', section: 'addresses' } },
  ])
  assert.equal(model.groups[0].nodes[0].target, undefined)
  assert.deepEqual(model.groups[0].nodes[1].target, { id: 'y', section: 'addresses' })
  assert.equal(model.groups[0].nodes[1].evidence.field, 'srcaddr')
  assert.equal(model.groups[1].label, 'Existing findings')
  assert.equal(supportsPolicyRelationships('cisco_asa', 'policies'), false)
})

test('incoming references preserve explicit direction and owner identity', () => {
  const model = policyRelationshipModel('fortigate', 'vips', { name: 'WEB' }, [
    { source_id: 'policy-id', target_id: 'vip-id', direction: 'incoming', category: 'Referencing configuration', field: 'dstaddr', name: 'allow-web', status: 'resolved', target: { id: 'policy-id', section: 'policies' } },
  ])
  assert.deepEqual(model.groups[0].nodes[0].evidence, { sourceId: 'policy-id', targetId: 'vip-id', field: 'dstaddr', direction: 'incoming' })
  assert.equal(model.groups[0].nodes[0].target.id, 'policy-id')
})

test('policy references distinguish direction and retain the field once', () => {
  const model = policyRelationshipModel('fortigate', 'vips', { name: 'VIP', vdom: 'root' }, [
    { source_id: 'vip', category: 'Network', field: 'extintf', name: 'wan2', status: 'resolved', scope: 'root', target: { id: 'i', section: 'interfaces' } },
    { source_id: 'group', direction: 'incoming', category: 'Referencing configuration', field: 'members', name: 'VIP-GROUP', status: 'resolved', scope: 'root', target: { id: 'g', section: 'vip_groups' } },
  ])
  assert.deepEqual(model.groups.map(g => g.label), ['References to · Network', 'Used by'])
  assert.equal(model.groups[0].nodes[0].detail, 'Interface · External interface (extintf)')
  assert.equal(model.groups[1].nodes[0].detail, 'VIP group · Member (members)')
})
