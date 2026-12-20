import assert from 'node:assert/strict'
import test from 'node:test'
import { interfaceTopologyRows } from '../../../src/features/report/presentation/topology.ts'

test('interface inventory must not overwrite the matching Phase 1 definition', () => {
  const inventory = [{ name: 'HQ', vdom: 'root', kind: 'tunnel', object_id: 'interface-id', ip: '10.0.0.1/30' }]
  const topology = [
    { name: 'HQ', vdom: 'root', kind: 'tunnel', topology_id: 'interface:0' },
    { name: 'HQ', vdom: 'root', kind: 'vpn', topology_id: 'vpn:0', remote_gateway: '192.0.2.1' },
  ]
  const [iface, phase1] = interfaceTopologyRows(inventory, topology)
  assert.equal(iface.object_id, 'interface-id')
  assert.equal(phase1.kind, 'vpn')
  assert.equal(phase1.object_id, undefined)
  assert.equal(phase1.remote_gateway, '192.0.2.1')
  assert.equal(phase1.ip, undefined)
})
