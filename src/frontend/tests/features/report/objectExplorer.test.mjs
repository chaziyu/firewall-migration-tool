import assert from 'node:assert/strict'
import test from 'node:test'
import * as jsxRuntime from 'react/jsx-runtime'
import { loadCjs, nodes } from '../../support/testHelpers.mjs'
import { addressKind, groupObjectTabs, hasLegacyAddressSemantics, numericAddressKey, objectCategory } from '../../../src/features/report/objects/objectTypes.ts'

test('address filters prefer normalized semantic kinds and retain a legacy fallback', () => {
  assert.equal(addressKind({ address_kind: 'wildcard_fqdn', type: 'fqdn' }), 'wildcard_fqdn')
  assert.equal(addressKind({ type: 'iprange' }), 'ip_range')
  assert.equal(addressKind({ type: 'ip_netmask' }), 'ip_subnet')
  assert.equal(addressKind({ type: 'fqdn', value: '*.example.test' }), 'wildcard_fqdn')
  assert.equal(addressKind({ type: 'unknown-vendor-type' }), 'unknown')
  assert.equal(hasLegacyAddressSemantics({ type: 'ipmask' }), true)
  assert.equal(hasLegacyAddressSemantics({ address_kind: 'ip_host', type: 'ipmask' }), false)
})

test('object navigation groups only known vendor capabilities and keeps unknowns visible', () => {
  assert.equal(objectCategory('addresses'), 'Network Objects')
  assert.equal(objectCategory('service_groups'), 'Service Objects')
  assert.equal(objectCategory('applications'), 'Application Objects')
  assert.equal(objectCategory('new_vendor_object'), 'Advanced Objects')
  assert.deepEqual(groupObjectTabs(['addresses', 'services', 'address_groups', 'new_vendor_object']),
    ['addresses', 'address_groups', 'services', 'new_vendor_object'])
})

test('address sort keys compare IPv4 and IPv6 numerically', () => {
  assert.ok(numericAddressKey('192.0.2.2/32').value < numericAddressKey('192.0.2.10/32').value)
  assert.ok(numericAddressKey('2001:db8::2/128').value < numericAddressKey('2001:db8::10/128').value)
  assert.equal(numericAddressKey('dynamic'), null)
})

test('address group inspector distinguishes active exclusions and navigates resolved members by stable ID', () => {
  const { AddressGroupExplorer } = loadCjs('../src/features/report/objects/AddressGroupExplorer.tsx', {
    'react/jsx-runtime': jsxRuntime,
  })
  let target = null
  const tree = nodes(AddressGroupExplorer({
    row: {
      configured_member_count: 1,
      resolved_member_count: 1,
      unresolved_member_count: 0,
      exclusion_enabled: false,
      relationship_members: [
        { configured_name: 'SERVER', target_object_id: 'stable-id', target_section: 'addresses', resolution_status: 'resolved' },
        { configured_name: 'BLOCKED', reference_type: 'group_exclusion', resolution_status: 'unresolved' },
      ],
    },
    onNavigateObject: (id, section) => { target = [id, section] },
  }))
  assert.ok(tree.some((node) => node.type === 'span' && node.props.children === 'Excluded (exclusion disabled): '))
  tree.find((node) => node.type === 'button' && node.props.children === 'SERVER').props.onClick()
  assert.deepEqual(target, ['stable-id', 'addresses'])
})

test('address where-used references navigate to their stable source object', () => {
  const { ObjectReferences } = loadCjs('../src/features/report/objects/ObjectReferences.tsx', {
    'react/jsx-runtime': jsxRuntime,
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
