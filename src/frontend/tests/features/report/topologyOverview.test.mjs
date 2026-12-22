import assert from 'node:assert/strict'
import test from 'node:test'
import { topologyNodes } from '../../../src/features/report/relationships/networkModel.ts'
import { buildTopologyOverview, topologyGroupPage, topologyRecordLabel, topologyAddress, TOPOLOGY_PAGE_SIZE } from '../../../src/features/report/relationships/topologyOverview.ts'

const rows = [
  { topology_id: 'agg', name: 'Core-LAG', kind: 'aggregate', vdom: 'root' },
  { topology_id: 'port3', topology_parent_id: 'agg', name: 'port3', kind: 'physical', vdom: 'root' },
  { topology_id: 'vlan', topology_parent_id: 'agg', name: 'Servers', kind: 'vlan', vdom: 'root' },
  { topology_id: 'dmz', name: 'dmz', kind: 'physical', vdom: 'root' },
  { topology_id: 'wan', name: 'wan1', kind: 'physical', vdom: 'root' },
  { topology_id: 'other', name: 'port3', kind: 'physical', vdom: 'other' },
]
const overview = (data = rows, scope = '', query = '', kind = '') => buildTopologyOverview(topologyNodes(data), scope, query, kind)

test('overview contains connected hierarchies and standalone interfaces without inferred links', () => {
  const result = overview()
  assert.equal(result.total, 6)
  assert.equal(result.visible, 6)
  assert.equal(result.links, 2)
  assert.equal(result.groups.length, 3)
  assert.deepEqual(result.groups[0].nodes.map(n => [n.id, n.parentId]), [['agg', undefined], ['port3', 'agg'], ['vlan', 'agg']])
  const standalone = result.groups.filter(g => g.kind === 'standalone')
  assert.deepEqual(standalone.map(g => g.nodes.map(n => n.id)), [['dmz', 'wan'], ['other']])
})
test('scope filter and name search preserve actual ancestor context without crossing duplicate names', () => {
  const result = overview(rows, 'root', 'Servers')
  assert.equal(result.total, 5)
  assert.equal(result.matching, 1)
  assert.deepEqual(result.groups[0].nodes.map(n => n.id), ['agg', 'vlan'])
  assert.equal(result.links, 1)
  const other = overview(rows, 'other', 'port3')
  assert.equal(other.groups[0].kind, 'standalone')
  assert.equal(other.groups[0].nodes[0].id, 'other')
})
test('type filter retains the matched node and explicit hierarchy context', () => {
  const result = overview(rows, 'root', '', 'VLAN / sub-interface')
  assert.equal(result.matching, 1)
  assert.equal(result.visible, 2)
  assert.deepEqual(result.groups[0].nodes.map(n => n.id), ['agg', 'vlan'])
})
test('cyclic links are withheld and duplicate topology identities are not resolved', () => {
  const result = overview([
    { topology_id: 'a', topology_parent_id: 'b', name: 'A' },
    { topology_id: 'b', topology_parent_id: 'a', name: 'B' },
    { topology_id: 'c', topology_parent_id: 'a', name: 'C' },
    { topology_id: 'dup', name: 'dup' },
    { topology_id: 'dup', name: 'dup' },
    { topology_id: 'orphan', topology_parent_id: 'dup', name: 'Orphan' },
  ])
  assert.equal(result.cyclic, 2)
  assert.equal(result.links, 1)
  const nodes = result.groups.flatMap(g => g.nodes)
  assert.equal(nodes.length, 6)
  assert.equal(nodes.find(n => n.id === 'a').parentId, undefined)
  assert.equal(nodes.find(n => n.id === 'b').parentId, undefined)
  assert.equal(nodes.find(n => n.id === 'c').parentId, 'a')
  assert.equal(nodes.find(n => n.id === 'orphan').parentId, undefined)
})
test('large hierarchy pages retain root and original off-page parent identities', () => {
  const data = Array.from({ length: 30 }, (_, i) => ({ topology_id: 'n' + i, topology_parent_id: i ? 'n' + (i - 1) : undefined, name: 'n' + i }))
  const [group] = overview(data).groups
  const page = topologyGroupPage(group, 1)
  assert.equal(page.nodes.length, TOPOLOGY_PAGE_SIZE + 1)
  assert.equal(page.nodes[0].id, 'n0')
  assert.equal(page.nodes[1].parentId, 'n12')
  assert.ok(!page.nodes.some(n => n.id === 'n12'))
  assert.equal(topologyGroupPage(group, 100).page, 2)
})
test('a large set of standalone interfaces is bounded per group page', () => {
  const result = overview(Array.from({ length: 122 }, (_, i) => ({ topology_id: 'i' + i, name: 'port' + i, kind: 'physical', vdom: 'root' })))
  assert.equal(result.groups.length, 1)
  assert.equal(result.links, 0)
  assert.equal(topologyGroupPage(result.groups[0], 0).nodes.length, 12)
  assert.equal(topologyGroupPage(result.groups[0], 10).nodes.length, 2)
})

test('same-named FortiGate tunnel interface and IPsec Phase 1 remain distinct', () => {
  const nodes = topologyNodes([
    { topology_id: 'interface:0', name: 'wan1', kind: 'physical', vdom: 'root' },
    { topology_id: 'interface:1', topology_parent_id: 'interface:0', name: 'HQ', kind: 'tunnel', vdom: 'root' },
    { topology_id: 'vpn:0', topology_parent_id: 'interface:0', name: 'HQ', kind: 'vpn', vdom: 'root' },
  ])
  assert.equal(topologyRecordLabel(nodes[1]), 'Tunnel interface')
  assert.equal(topologyRecordLabel(nodes[2]), 'IPsec Phase 1')
  const result = buildTopologyOverview(nodes, 'root', '', 'VPN / tunnel')
  assert.equal(result.links, 2)
  assert.deepEqual(result.groups[0].nodes.map(n => n.id), ['interface:0', 'interface:1', 'vpn:0'])
})
test('CIDR formatting accepts only valid contiguous IPv4 masks', () => {
  assert.equal(topologyAddress('169.254.1.1 255.255.255.0'), '169.254.1.1/24')
  assert.equal(topologyAddress('192.0.2.4 255.255.255.252'), '192.0.2.4/30')
  assert.equal(topologyAddress('192.0.2.4 255.0.255.0'), '192.0.2.4 255.0.255.0')
  assert.equal(topologyAddress('999.0.2.4 255.255.255.0'), '999.0.2.4 255.255.255.0')
  assert.equal(topologyAddress('2001:db8::1/64'), '2001:db8::1/64')
  assert.equal(topologyAddress(['192.0.2.4 255.255.255.0', '2001:db8::1/64']), '192.0.2.4/24, 2001:db8::1/64')
})

test('diagram sorts hierarchy roots and standalone nodes naturally and children by tag or unit', () => {
  const data = [
    { name: 'port10', kind: 'physical', topology_id: 'p10' },
    { name: 'Alpha', kind: 'vlan', vlan_id: 20, topology_id: 'v20', topology_parent_id: 'p2' },
    { name: 'port2', kind: 'physical', topology_id: 'p2' },
    { name: 'port1', kind: 'physical', topology_id: 'p1' },
    { name: 'Zulu', kind: 'vlan', tag: '10', topology_id: 'v10', topology_parent_id: 'p2' },
    { name: 'port10.2', unit: 2, topology_id: 'u2', topology_parent_id: 'p10' },
    { name: 'port11', kind: 'physical', topology_id: 'p11' },
    { name: 'port3', kind: 'physical', topology_id: 'p3' },
    { name: 'port10.0', unit: 0, topology_id: 'u0', topology_parent_id: 'p10' },
  ]
  const before = structuredClone(data)
  const result = overview(data)
  assert.deepEqual(result.groups.filter(g => g.kind === 'hierarchy').map(g => g.nodes.map(n => n.id)), [['p2', 'v10', 'v20'], ['p10', 'u0', 'u2']])
  assert.deepEqual(result.groups.filter(g => g.kind === 'standalone').flatMap(g => g.nodes.map(n => n.id)), ['p1', 'p3', 'p11'])
  assert.equal(result.links, 4)
  assert.deepEqual(data, before)
})
