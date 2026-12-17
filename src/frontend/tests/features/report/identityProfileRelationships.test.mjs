import assert from 'node:assert/strict'
import test from 'node:test'
import { identityRelationshipModel, securityProfileRelationshipModel } from '../../../src/features/report/relationships/identityProfileModel.ts'

test('identity dependencies and consumers preserve resolution, scope and direction', () => {
  const root = { id: 'group', name: 'Remote users', section: 'user_groups', scope: 'root' }
  const model = identityRelationshipModel(root, {
    dependencies: [
      { configured_name: 'LDAP', reference_field: 'members', resolution_status: 'Resolved', object_id: 'ldap', section: 'ldap_servers' },
      { configured_name: 'Missing', reference_field: 'members', resolution_status: 'Missing from source', object_id: 'bad', section: 'ldap_servers' },
    ],
    consumers: [{ configured_name: 'SSL VPN rule 1', reference_field: 'groups', resolution_status: 'Resolved', section: 'ssl_vpn_settings', scope: 'root' },
      { configured_name: 'Policy 7', reference_field: 'groups', resolution_status: 'Resolved', object_id: 'policy', section: 'policies' }],
  })
  assert.equal(model.groups[0].nodes[0].target.id, 'ldap')
  assert.equal(model.groups[0].nodes[1].status, 'unresolved')
  assert.equal(model.groups[0].nodes[1].target, undefined)
  assert.equal(model.groups[1].nodes[0].target, undefined)
  assert.equal(model.groups[1].nodes[1].evidence.direction, 'incoming')
  assert.equal(model.groups[1].nodes[1].target.id, 'policy')
})
test('profile groups and direct/indirect policy assignments remain distinct', () => {
  const model = securityProfileRelationshipModel({ name: 'IPS', object_id: 'ips',
    referencing_profile_groups: [{ name: 'UTM', section: 'profile_groups', object_id: 'utm', status: 'Resolved' }],
    referencing_policies: [{ name: 'P1', section: 'policies', object_id: 'p1', assignments: ['Direct', 'Profile Group'], status: 'Disabled' }],
    policy_references: 1, reference_coverage: 'Partial', password: 'do-not-render' }, 'ips_sensors')
  assert.equal(model.groups[0].nodes[0].target.id, 'utm')
  assert.equal(model.groups[1].relation, 'direct')
  assert.equal(model.groups[2].relation, 'indirect')
  assert.equal(model.groups[2].nodes[0].evidence, undefined)
  assert.match(model.groups[1].nodes[0].detail, /Configured state: Disabled/)
  assert.ok(!JSON.stringify(model).includes('do-not-render'))
})
test('unresolved profile assignments cannot be opened', () => {
  const model = securityProfileRelationshipModel({ name: 'UTM', profile_dependencies: [{ name: 'missing', section: 'ips_sensors', status: 'Ambiguous', object_id: 'unsafe' }] })
  assert.equal(model.groups[0].nodes[0].target, undefined)
  assert.equal(model.groups[0].nodes[0].status, 'ambiguous')
})
