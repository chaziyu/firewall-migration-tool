import assert from 'node:assert/strict'
import test from 'node:test'
import { systemRelationshipModel, systemNeedsEvidence } from '../../../src/features/report/relationships/systemModel.ts'

test('FortiGate HA does not expose secrets or imply peer state', () => {
  const model = systemRelationshipModel('fortigate', 'ha_config', { group_name: 'HQ', priority: 0, password: 'secret-value', hbdev: 'port3 100', session_pickup: 'enable' }, [])
  assert.equal(model.root.label, 'HQ')
  assert.equal(model.groups[0].nodes.find(n => n.label === 'priority').detail, '0')
  assert.ok(!JSON.stringify(model).includes('secret-value'))
  assert.match(model.note, /roles.*unknown/)
})
test('PAN HA ports are source-only and not linked to invented inventory records', () => {
  const model = systemRelationshipModel('palo_alto', 'ha_configs', { interface: { ha1: { port: 'ha1', password: 'hidden' } } }, [])
  assert.equal(model.groups[0].nodes[0].status, 'source_only')
  assert.equal(model.groups[0].nodes[0].target, undefined)
  assert.ok(!JSON.stringify(model).includes('hidden'))
  assert.equal(systemNeedsEvidence('palo_alto', 'ha_configs'), false)
})
test('FortiGate management separates primary, IPv6 and secondary access', () => {
  const model = systemRelationshipModel('fortigate', 'interfaces', { name: 'wan1', allowaccess: ['ping'], ipv6: { ip6_allowaccess: ['https'] }, secondary_ips: [{ ip: '192.0.2.2', allowaccess: ['ssh'] }] }, [
    { category: 'Administrator scope associations', source_id: 'admin', field: 'vdoms', name: 'admin', status: 'reported', target: { id: 'a', section: 'administrators' } },
  ])
  assert.deepEqual(model.groups.slice(0, 3).map(g => g.nodes[0].label), ['ping', 'https', 'ssh'])
  assert.equal(model.groups[3].relation, 'associated')
  assert.equal(model.groups[3].nodes[0].target.id, 'a')
  assert.equal(model.groups[3].nodes[0].evidence, undefined)
})
test('PAN profile preserves explicit disabled values and permitted IPs only', () => {
  const model = systemRelationshipModel('palo_alto', 'management_profiles', { protocols: { https: 'no', http: 'yes', secret: 'never' }, permitted_ips: ['192.0.2.0/24'] }, [
    { category: 'Referencing interfaces', source_id: 'i', field: 'management_profile', name: 'ethernet1/1', status: 'resolved', target: { id: 'i', section: 'interface_topology' }, direction: 'incoming' },
  ])
  assert.equal(model.groups[0].nodes.find(n => n.label === 'https').detail, 'no')
  assert.equal(model.groups[1].nodes[0].label, '192.0.2.0/24')
  assert.equal(model.groups[2].nodes[0].target.id, 'i')
  assert.ok(!JSON.stringify(model).includes('never'))
})

test('PAN nested HA monitoring preserves configured group names without guessing runtime state', () => {
  const linkEntry = { '@attributes': { name: 'uplinks' }, interface: { member: ['ethernet1/1'] } }
  const destinationEntry = { '@attributes': { name: 'probe' } }
  const routerEntry = { '@attributes': { name: 'default' }, 'destination-ip-group': { entry: destinationEntry } }
  const monitoring = {
    'link-monitoring': { 'link-group': { entry: linkEntry } },
    'path-monitoring': { 'path-group': { 'virtual-router': { entry: routerEntry } } },
  }
  const model = systemRelationshipModel('palo_alto', 'ha_configs', { group: { mode: { 'active-passive': {} }, monitoring } }, [])
  assert.equal(model.groups.find(g => g.label === 'Configured link groups').nodes[0].label, 'uplinks')
  assert.match(model.groups.find(g => g.label === 'Configured path groups').nodes[0].detail, /probe/)
  assert.equal(model.groups.find(g => g.label === 'Configured link groups').nodes[0].target, undefined)
})

test('topology references prioritize reported attachment and membership over management settings', () => {
  const model = systemRelationshipModel('fortigate', 'interface_topology', { name: 'agg', parent: 'port1', members: ['port2'], allowaccess: ['ping'] }, [])
  assert.deepEqual(model.groups.slice(0, 3).map(g => g.nodes[0].label), ['port1', 'port2', 'ping'])
  assert.equal(model.groups[0].nodes[0].target, undefined)
})
