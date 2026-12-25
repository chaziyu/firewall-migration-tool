import assert from 'node:assert/strict'
import test from 'node:test'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, loadCjs, nodes } from '../../support/testHelpers.mjs'
import { addressKind, addressKindLabel, groupObjectTabs, numericAddressKey, objectCategory } from '../../../src/features/report/objects/objectTypes.ts'

test('address filters prefer normalized semantic kinds and retain a legacy fallback', () => {
  assert.equal(addressKind({ address_kind: 'wildcard_fqdn', type: 'fqdn' }), 'wildcard_fqdn')
  assert.equal(addressKind({ type: 'iprange' }), 'ip_range')
  assert.equal(addressKind({ type: 'ip_netmask' }), 'ip_subnet')
  assert.equal(addressKind({ type: 'fqdn', value: '*.example.test' }), 'wildcard_fqdn')
  assert.equal(addressKind({ type: 'unknown-vendor-type' }), 'unknown')
  assert.equal(addressKind({ type: 'Host', value: '192.0.2.1' }), 'ip_host')
  assert.equal(addressKind({ type: 'Network', value: '192.0.2.0/24' }), 'ip_subnet')
  assert.equal(addressKind({ type: 'Network', value: '192.0.2.1/32' }), 'ip_host')
  assert.equal(addressKind({ type: 'Network', value: '2001:db8::1/128' }), 'ip_host')
  assert.equal(addressKind({ type: 'Range', value: '192.0.2.1-192.0.2.9' }), 'ip_range')
  assert.equal(addressKindLabel({ type: 'Network', value: '192.0.2.0/24' }), 'IP Subnet')
})

test('object navigation groups only known vendor capabilities and keeps unknowns visible', () => {
  assert.equal(objectCategory('addresses'), 'Network Objects')
  assert.equal(objectCategory('service_groups'), 'Service Objects')
  assert.equal(objectCategory('applications'), 'Application Objects')
  assert.equal(objectCategory('new_vendor_object'), 'Advanced Objects')
  assert.deepEqual(groupObjectTabs(['addresses', 'services', 'address_groups', 'new_vendor_object']),
    ['addresses', 'address_groups', 'services', 'new_vendor_object'])
  assert.deepEqual(groupObjectTabs(['addresses', 'protocol_options', 'schedules', 'external_resources', 'object_analysis']),
    ['addresses', 'protocol_options', 'schedules', 'external_resources', 'object_analysis'])
})

test('address sort keys compare IPv4 and IPv6 numerically', () => {
  assert.ok(numericAddressKey('192.0.2.2/32').value < numericAddressKey('192.0.2.10/32').value)
  assert.ok(numericAddressKey('2001:db8::2/128').value < numericAddressKey('2001:db8::10/128').value)
  assert.equal(numericAddressKey('dynamic'), null)
})

test('address group inspector passes membership evidence and navigation to the shared viewer', () => {
  const { AddressGroupExplorer } = loadCjs('../src/features/report/objects/AddressGroupExplorer.tsx', {
    'react/jsx-runtime': jsxRuntime,
    '../relationships/RelationshipViewer': { RelationshipViewer: 'RelationshipViewer' },
    '../relationships/model': { groupRelationships: row => ({ root: { label: row.name }, groups: row.relationship_members }) },
  })
  const navigate = () => {}
  const row = { name: 'GROUP', configured_member_count: 1, relationship_members: [
    { configured_name: 'SERVER', target_object_id: 'stable-id', target_section: 'addresses', resolution_status: 'resolved' },
    { configured_name: 'BLOCKED', reference_type: 'group_exclusion', resolution_status: 'unresolved' },
  ] }
  const viewer = nodes(AddressGroupExplorer({ row, onNavigateObject: navigate })).find(node => node.type === 'RelationshipViewer')
  assert.equal(viewer.props.navigate, navigate)
  assert.deepEqual(viewer.props.model.groups, row.relationship_members)
})

test('address where-used references navigate to their stable source object', () => {
  const { ObjectReferences } = loadCjs('../src/features/report/objects/ObjectReferences.tsx', {
    'react/jsx-runtime': jsxRuntime,
    '../reportFormatting': loadCjs('../src/features/report/reportFormatting.ts', {}),
    './ObjectExplorer.module.css': new Proxy({}, { get: (_target, key) => String(key) }),
  })
  let target = null
  const tree = nodes(ObjectReferences({
    row: { name: 'SERVER', incoming_references: [{
      source_object_id: 'policy-id', source_section: 'policies', reference_type: 'policy_source',
      configured_name: 'SERVER', resolution_status: 'resolved',
    }] },
    onNavigateObject: (id, section) => { target = [id, section] },
  }))
  tree.find((node) => node.type === 'button').props.onClick()
  assert.deepEqual(target, ['policy-id', 'policies'])
})

test('analysis cancels replaced requests and ignores stale results', async () => {
  const harness = createHookHarness()
  const calls = []
  const { useObjectAnalysis } = loadCjs('../src/features/report/objects/analysis/useObjectAnalysis.ts', {
    react: harness.hooks,
    '../../../source/sourceApi': { fetchObjectAnalysis: (vendor, source, mode, options) =>
      new Promise(resolve => calls.push({ source, mode, options, resolve })) },
  })
  const source = {}
  async function render(evidence, active) {
    harness.resetCursor()
    const result = useObjectAnalysis({ vendor: 'fortigate', sourceEvidence: evidence }, 'usage', {}, active)
    harness.flushEffects()
    await new Promise(resolve => setTimeout(resolve, 180))
    return result
  }
  await render(source, false)
  assert.equal(calls.length, 0)
  await render(source, true)
  const replacement = {}
  await render(replacement, true)
  assert.equal(calls[0].options.signal.aborted, true)
  calls[1].resolve({ source_digest: 'current' })
  calls[0].resolve({ source_digest: 'old' })
  await Promise.resolve()
  assert.equal((await render(replacement, true)).data.source_digest, 'current')
  assert.equal((await render(source, false)).data, undefined)
})

test('selected-address analysis distinguishes loading, error, empty and matching relationships', () => {
  const harness = createHookHarness()
  let response = {}
  const calls = []
  const { ObjectAnalysisDetails } = loadCjs('../src/features/report/objects/analysis/ObjectAnalysisDetails.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    './Results': { AddressLink: 'AddressLink', Dependencies: 'Dependencies', Pager: 'Pager' },
    './useObjectAnalysis': { useObjectAnalysis: (_context, mode, query, active) => { calls.push({ mode, query, active }); return response } },
    './ObjectAnalysis.module.css': {},
  })
  const context = { id: 'selected', vendor: 'fortigate', sourceEvidence: {}, onNavigateObject() {} }
  function render(mode = 'overlaps') {
    harness.resetCursor()
    return nodes(ObjectAnalysisDetails({ ...context, mode }))
  }
  assert.ok(render().some(n => n.props.role === 'status' && n.props.children === 'Loading related addresses…'))
  assert.equal(calls.at(-1).query.focus, 'selected')
  response = { error: 'Failed', retry() {} }
  assert.ok(render().some(n => n.props.children === 'Analysis failed. Retry'))
  response = { data: { summary: {}, results: [], pagination: { has_more: false } } }
  assert.ok(render().some(n => n.props.children === 'No matching objects reported.'))
  response = { data: { summary: { equal: 1 }, results: [{ left: { object_id: 'selected' }, right: { object_id: 'other' } }], pagination: { has_more: false } } }
  assert.equal(render().find(n => n.type === 'AddressLink').props.row.object_id, 'other')
  assert.ok(render('references').some(n => n.type === 'Dependencies' && n.props.focus === 'selected'))
  assert.equal(calls.at(-1).active, false)
})
