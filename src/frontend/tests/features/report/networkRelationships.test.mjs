import assert from 'node:assert/strict'
import test from 'node:test'
import { topologyNodes, topologyModel, sdwanNodes, sdwanModel } from '../../../src/features/report/relationships/networkModel.ts'

test('topology uses stable parent IDs, not duplicate names or display order', () => {
  const rows = [
    { topology_id: 'b-parent', name: 'agg', vdom: 'b' },
    { topology_id: 'a-parent', name: 'agg', vdom: 'a' },
    { topology_id: 'a-vlan', topology_parent_id: 'a-parent', name: 'vlan10', kind: 'vlan', vdom: 'a' },
    { topology_id: 'a-port', topology_parent_id: 'a-parent', name: 'port3', kind: 'physical', vdom: 'a' },
  ]
  const nodes = topologyNodes(rows)
  const model = topologyModel(nodes, nodes[1])
  assert.deepEqual(model.groups[1].nodes.map(n => n.target.id), ['a-vlan', 'a-port'])
  assert.equal(topologyModel(nodes, nodes[2]).groups[0].nodes[0].target.id, 'a-parent')
  assert.equal(topologyModel(nodes, nodes[0]).groups[1].nodes.length, 0)
})
test('duplicate parent identities are not linked and unresolved PAN edges remain non-navigable', () => {
  const nodes = topologyNodes([
    { topology_id: 'dup', name: 'port1' }, { topology_id: 'dup', name: 'port1' },
    { topology_id: 'child', topology_parent_id: 'dup', name: 'tunnel', topology_relationships: [
      { source_id: 'child', target_id: 'dup', target_name: 'port1', relation_type: 'interface', field: 'interface', status: 'AMBIGUOUS' },
    ] },
  ])
  assert.equal(nodes[2].parentId, undefined)
  const edge = topologyModel(nodes, nodes[2]).groups.find(g => g.label === 'Configured relationship evidence').nodes[0]
  assert.equal(edge.status, 'ambiguous')
  assert.equal(edge.target, undefined)
})
test('PAN topology preserves explicit relationship direction and duplicate evidence', () => {
  const e = { source_id: 'zone', target_id: 'port', source_name: 'trust', target_name: 'ethernet1/1', status: 'RESOLVED', relation_type: 'zone-member', field: 'members' }
  const nodes = topologyNodes([{ topology_id: 'port', name: 'ethernet1/1', topology_relationships: [e, e] }])
  const group = topologyModel(nodes, nodes[0]).groups.find(g => g.label === 'Configured relationship evidence')
  assert.equal(group.nodes.length, 1)
  assert.equal(group.nodes[0].evidence.direction, 'incoming')
  assert.equal(group.nodes[0].target, undefined)
})
const entry = { vdom: 'root', zones: [{ name: 'internet' }, { name: 'private' }],
  members: [{ seq_num: 1, interface: 'wan1', zone: 'internet' }, { seq_num: 2, interface: 'wan2' }],
  services: [{ id: 1, name: 'web', priority_members: [1, 2], priority_zone: ['internet'], sla: [{ health_check: 'probe', id: 2, resolution_status: 'Missing' }] }],
  health_checks: [{ name: 'probe', members: [1], sla: [{ id: 1, latency_threshold: 100 }] }] }
test('SD-WAN zone uses explicit member and scoped consumer references only', () => {
  const nodes = sdwanNodes(entry)
  const model = sdwanModel(entry, nodes, nodes[0], [
    { source_id: 'p', zone: 'internet', category: 'Policy consumers', field: 'dstintf', name: 'web', status: 'resolved', target: { id: 'p', section: 'policies' } },
    { source_id: 'q', zone: 'private', category: 'Policy consumers', field: 'dstintf', name: 'private', status: 'resolved' },
  ])
  assert.deepEqual(model.groups.find(g => g.label === 'Member consumers').nodes.map(n => n.label), ['wan1 #1'])
  assert.deepEqual(model.groups.find(g => g.label === 'Policy consumers').nodes.map(n => n.label), ['web'])
  assert.match(model.note, /not measurements/)
})
test('SD-WAN rules preserve unresolved SLA IDs and ambiguous member references', () => {
  const duplicate = { ...entry, members: [...entry.members, { seq_num: 1, interface: 'other' }] }
  const nodes = sdwanNodes(duplicate)
  const model = sdwanModel(duplicate, nodes, nodes.find(n => n.kind === 'rule'))
  const members = model.groups.find(g => g.label === 'Member references').nodes
  assert.equal(members[0].status, 'ambiguous')
  assert.equal(members[0].target, undefined)
  assert.equal(members[1].status, 'resolved')
  const sla = model.groups.find(g => g.label === 'SLA targets').nodes[0]
  assert.equal(sla.status, 'missing')
  assert.equal(sla.target, undefined)
})
