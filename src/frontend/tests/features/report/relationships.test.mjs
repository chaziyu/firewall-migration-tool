import assert from 'node:assert/strict'
import test from 'node:test'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, loadCjs, nodes } from '../../support/testHelpers.mjs'
import { vpnRelationships, objectRelationships, groupRelationships, combinedObjectRelationships, relationshipStatusLabel, relationshipStatusTone, relationshipPageTotal, classifyRelationshipGroup, semanticRoleLabel } from '../../../src/features/report/relationships/model.ts'

test('VPN relationships use only reported evidence and keep empty groups', () => {
  const model = vpnRelationships({ name: 'HQ', health: 'healthy', vdom: 'root', phase1: { interface: 'wan1', psk: 'never-display' }, phase2: [{ name: 'P2', local_selector: '10.0.0.0/24', remote_selector: '10.1.0.0/24' }], binding: { tunnel_interface: 'HQ' }, routes: [], policies: [{ policy_id: 12, action: 'accept', nat: false }] }, false)
  assert.equal(model.root.label, 'HQ')
  assert.equal(model.groups[0].nodes[0].detail, 'wan1')
  assert.equal(model.groups[1].nodes.length, 1)
  assert.equal(model.groups[3].nodes.length, 0)
  assert.equal(model.groups[4].nodes[0].label, '12')
  assert.ok(!JSON.stringify(model).includes('never-display'))
  assert.match(model.note, /not packet-processing order/)
})
test('PAN-OS gateway and proxy ID evidence is preserved', () => {
  const model = vpnRelationships({ name: 'T', health: 'unknown', phase1: { ike_gateways: [{ name: 'GW', local_interface: 'ethernet1/1' }] }, phase2: [{ name: 'proxy-id' }] }, true)
  assert.equal(model.groups[0].nodes[0].label, 'GW')
  assert.equal(model.groups[1].nodes[0].label, 'proxy-id')
})
test('object dependencies retain occurrences and scope without inventing paths', () => {
  const row = { name: 'SERVER', scope_id: 'root', normalized_value: '192.0.2.1/32' }
  const edge = { source_object_id: 'policy-1', source_section: 'policies', source_name: 'policy', scope_id: 'root', reference_field: 'srcaddr', configured_name: 'GROUP', resolution_status: 'resolved' }
  const model = objectRelationships(row, [edge, { ...edge, reference_field: 'dstaddr' }, { ...edge, resolution_status: 'unresolved' }], 'indirect')
  assert.equal(model.groups[0].relation, 'indirect')
  assert.equal(model.groups[0].nodes.length, 3)
  assert.deepEqual(model.groups[0].nodes[0].target, { id: 'policy-1', section: 'policies' })
  assert.equal(model.groups[0].nodes[2].target, undefined)
  assert.match(model.groups[0].nodes[0].detail, /References: GROUP/)
  assert.match(model.note, /Intermediate paths are not provided/)
})

test('group graph preserves exclusions, unresolved names and stable navigation', () => {
  const model = groupRelationships({ name: 'G', vdom: 'root', exclusion_enabled: false, relationship_members: [
    { configured_name: 'NESTED', target_object_id: 'group-id', target_section: 'address_groups', resolution_status: 'resolved' },
    { configured_name: 'MISSING', resolution_status: 'unresolved' },
    { configured_name: 'EXCLUDED', reference_type: 'group_exclusion', resolution_status: 'unresolved' },
  ] })
  assert.deepEqual(model.groups[0].nodes[0].target, { id: 'group-id', section: 'address_groups' })
  assert.equal(model.groups[0].nodes[1].target, undefined)
  assert.equal(model.groups[1].label, 'Configured exclusions (not enabled)')
  assert.equal(model.groups[1].nodes.length, 1)
  assert.match(groupRelationships({ membership_completeness: 'runtime_dependent' }).note, /runtime tags/)
})

test('combined dependencies use both occurrence totals and do not invent intermediate paths', () => {
  const model = combinedObjectRelationships({ name: 'SERVER', direct_reference_occurrences: 51, indirect_reference_occurrences: 120, direct: [], indirect: [] })
  assert.deepEqual(model.groups.map(g => [g.relation, g.total]), [['direct', 51], ['indirect', 120]])
  assert.match(model.note, /Intermediate dependency paths are not reported/)
})

test('viewer selects relationship categories and exposes a single server pager', () => {
  const harness = createHookHarness()
  const { RelationshipViewer } = loadCjs('../src/features/report/relationships/RelationshipViewer.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    '../../../components/templates/TabBar': { TabBar: 'TabBar' },
    './model': { relationshipStatusLabel, relationshipStatusTone, relationshipPageTotal, classifyRelationshipGroup, semanticRoleLabel },
  })
  const model = combinedObjectRelationships({ name: 'SERVER', direct_reference_occurrences: 51, indirect_reference_occurrences: 120,
    direct: [{ source_name: 'group-a', resolution_status: 'resolved' }],
    indirect: [{ source_name: 'policy-b', resolution_status: 'resolved' }] })
  let requested = null
  const props = { model, serverPage: { offset: 0, total: 120, loading: false, change: n => { requested = n } } }
  const render = () => { harness.resetCursor(); return nodes(RelationshipViewer(props)) }
  let tree = render()
  const indirect = tree.find(n => n.type === 'select')
  assert.ok(indirect)
  indirect.props.onChange({ target: { value: 'Used indirectly by' } })
  tree = render()
  assert.equal(tree.find(n => n.type === 'select').props.value, 'Used indirectly by')
  const next = tree.filter(n => n.type === 'button' && n.props.children === 'Next')
  assert.equal(next.length, 1)
  next[0].props.onClick()
  assert.equal(requested, 50)
})

test('relationship status display preserves meaning across vendor casing', () => {
  assert.equal(relationshipStatusLabel('SOURCE_ONLY'), 'Source only')
  assert.equal(relationshipStatusLabel('reported'), 'Reported association')
  assert.equal(relationshipStatusTone('Missing from source'), 'review')
  assert.equal(relationshipStatusTone('Disabled'), 'neutral')
  assert.equal(relationshipPageTotal({ total: 2, nodes: [] }, 120), 2)
  assert.equal(relationshipPageTotal({ total: 0, nodes: [] }, 120), 0)
})

test('switching to a shorter dependency category resets the server offset', () => {
  const harness = createHookHarness()
  const { RelationshipViewer } = loadCjs('../src/features/report/relationships/RelationshipViewer.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    '../../../components/templates/TabBar': { TabBar: 'TabBar' },
    './model': { relationshipStatusLabel, relationshipStatusTone, relationshipPageTotal, classifyRelationshipGroup, semanticRoleLabel },
  })
  const model = combinedObjectRelationships({ name: 'SERVER', direct_reference_occurrences: 3, indirect_reference_occurrences: 120, direct: [], indirect: [] })
  let requested = null
  const props = { model, initialGroup: 1, serverPage: { offset: 100, total: 120, loading: false, change: n => { requested = n } } }
  const render = () => { harness.resetCursor(); return nodes(RelationshipViewer(props)) }
  let tree = render()
  tree.find(n => n.type === 'select').props.onChange({ target: { value: 'Used by' } })
  assert.equal(requested, 0)
  props.serverPage.offset = 0
  tree = render()
  assert.equal(tree.filter(n => n.type === 'button' && n.props.children === 'Next').length, 0)
})

test('list-first view omits empty groups and finds a policy beyond the first page', () => {
  const harness = createHookHarness()
  const { RelationshipViewer } = loadCjs('../src/features/report/relationships/RelationshipViewer.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    '../../../components/templates/TabBar': { TabBar: 'TabBar' },
    './model': { relationshipStatusLabel, relationshipStatusTone, relationshipPageTotal, classifyRelationshipGroup, semanticRoleLabel },
  })
  let opened
  const model = { root: { label: 'default', detail: 'IPS profile' }, note: 'Configured assignments only.', groups: [
    { label: 'Referencing groups', relation: 'direct', nodes: [] },
    { label: 'Direct policy assignments', relation: 'direct', nodes: Array.from({ length: 312 }, (_, i) => ({ label: 'Policy ' + (i + 1), detail: 'root', status: 'resolved', target: { id: String(i + 1), section: 'policies' } })) },
    { label: 'Via groups', relation: 'indirect', nodes: [] },
  ] }
  const render = () => { harness.resetCursor(); return nodes(RelationshipViewer({ model, navigate: (id, section) => { opened = [id, section] } })) }
  let tree = render()
  assert.ok(!tree.some(n => n.type === 'TabBar' || n.type === 'dialog'))
  assert.ok(!tree.some(n => n.type === 'select'))
  assert.ok(!tree.some(n => n.type === 'h4' && n.props.children === 'Selected node'))
  tree.find(n => n.props['aria-label'] === 'Find relationships').props.onChange({ target: { value: 'Policy 312' } })
  tree = render()
  const result = tree.find(n => n.type === 'button' && n.props.children === 'Policy 312')
  assert.ok(result)
  result.props.onClick()
  assert.deepEqual(opened, ['312', 'policies'])
  assert.ok(!tree.some(n => n.type === 'dialog' || n.type === 'TabBar'))
})

test('small relationship groups are simultaneously visible without nested dialogs or search', () => {
  const harness = createHookHarness()
  const { RelationshipViewer } = loadCjs('../src/features/report/relationships/RelationshipViewer.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    './model': { relationshipStatusLabel, relationshipStatusTone, relationshipPageTotal, classifyRelationshipGroup, semanticRoleLabel },
  })
  const model = { root: { label: 'EUC', detail: '' }, note: 'Configuration only.', groups: [
    { label: 'Services', relation: 'associated', nodes: [{ label: 'ping', detail: 'Configured allowaccess' }] },
    { label: 'Administrators', relation: 'associated', nodes: [{ label: 'admin', detail: 'Reported scope' }] },
  ] }
  const tree = nodes(RelationshipViewer({ model }))
  assert.ok(tree.some(n => n.type === 'section' && n.props['aria-label'] === 'Services'))
  assert.ok(tree.some(n => n.type === 'section' && n.props['aria-label'] === 'Administrators'))
  assert.ok(!tree.some(n => ['dialog', 'select', 'input'].includes(n.type)))
})

test('identical reference detail appears once while distinct evidence remains per row', () => {
  const harness = createHookHarness()
  const { RelationshipViewer } = loadCjs('../src/features/report/relationships/RelationshipViewer.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    './model': { relationshipStatusLabel, relationshipStatusTone, relationshipPageTotal, classifyRelationshipGroup, semanticRoleLabel },
  })
  const model = { root: { label: 'EUC', detail: '' }, note: '', groups: [
    { label: 'Administrators', relation: 'associated', nodes: [{ label: 'admin1', detail: 'Scope only', status: 'reported' }, { label: 'admin2', detail: 'Scope only', status: 'reported' }] },
  ] }
  const tree = nodes(RelationshipViewer({ model }))
  assert.equal(tree.filter(n => n.props?.children === 'Scope only').length, 1)
})

test('a small server-backed reference collection needs neither search nor category selection', () => {
  const harness = createHookHarness()
  const { RelationshipViewer } = loadCjs('../src/features/report/relationships/RelationshipViewer.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    './model': { relationshipStatusLabel, relationshipStatusTone, relationshipPageTotal, classifyRelationshipGroup, semanticRoleLabel },
  })
  const model = combinedObjectRelationships({ name: 'HOST', scope_id: 'root', direct_reference_occurrences: 1, indirect_reference_occurrences: 0, direct: [
    { source_name: 'ALLOW', source_object_id: 'p', source_section: 'policies', scope_id: 'root', reference_field: 'dstaddr', configured_name: 'HOST', resolution_status: 'resolved' },
  ], indirect: [] })
  const tree = nodes(RelationshipViewer({ model, navigate() {}, serverPage: { offset: 0, total: 1, loading: false, change() {} } }))
  assert.ok(!tree.some(n => ['input', 'select'].includes(n.type)))
  assert.ok(!tree.some(n => n.props?.children === 'Resolved'))
  assert.equal(model.groups[0].nodes[0].detail, 'Firewall policy · Destination address (dstaddr)')
})
