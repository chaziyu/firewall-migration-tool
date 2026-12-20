import assert from 'node:assert/strict'
import test from 'node:test'
import { routePath, routeRelationshipModel } from '../../../src/features/report/relationships/routeModel.ts'

test('FortiGate route path keeps VRF zero and dynamic gateway separate', () => {
  const path = routePath('fortigate', { vdom: 'root', vrf: 0, destination: '0.0.0.0/0', dynamic_gateway: 'enable', device: 'wan1' })
  assert.equal(path[0].value, 'root · VRF 0')
  assert.equal(path[2].value, 'Dynamic gateway')
  assert.equal(path[3].value, 'wan1')
})
test('blackhole does not show a forwarding egress', () => {
  assert.equal(routePath('fortigate', { blackhole: 'enable', device: 'wan1' }).length, 3)
  assert.equal(routePath('palo_alto', { nexthop_type: 'discard' })[2].value, 'Discard / blackhole')
})
test('PAN-OS next router preserves context and does not invent egress', () => {
  const path = routePath('palo_alto', { router: 'default', scope: 'device', nexthop_type: 'next-vr', nexthop: 'edge' })
  assert.equal(path[2].value, 'next-vr · edge')
  assert.equal(path.length, 3)
})
test('route subnet evidence is derived and ambiguous references are not navigable', () => {
  const model = routeRelationshipModel('fortigate', { route_id: 0, distance: 0, priority: 0, review: ['Review route'] }, [
    { source_id: 'r', category: 'Gateway subnet evidence', field: 'gateway', name: '192.0.2.1', status: 'derived' },
    { source_id: 'r', category: 'Egress references', field: 'device', name: 'wan1', status: 'ambiguous', target: { id: 'i', section: 'interfaces' } },
  ])
  assert.equal(model.root.label, '0')
  assert.match(model.root.detail, /Distance 0/)
  assert.equal(model.groups[0].relation, 'associated')
  assert.equal(model.groups[1].nodes[0].target, undefined)
  assert.match(model.note, /not gateway reachability/)
})
