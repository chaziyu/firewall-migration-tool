import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createHookHarness, createSharedVite, loadSourceReport, nodes } from '../../support/testHelpers.mjs'
import {
  inventoryCellTone,
  defaultColumns,
  detailGroups,
  csvColumnsForRows,
  tableColumnLabel,
  restoreColumnSelection,
  rowColumns,
  rowSemanticClass,
  subtypeFilterTabs,
} from '../../../src/features/report/reportPresentation.ts'
import { identityCategories, identityNavigation } from '../../../src/features/report/identity/categories.ts'
import { navigationGroups } from '../../../src/features/report/securityProfiles/categories.ts'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('Users & Auth two-level navigation groups categories, hides single-tab row, remembers choices, and resets on new config', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  let data = {
    vendor: 'fortigate',
    source_digest: 'digest-1',
    sections: {
      local_users: [{ name: 'vpn_user' }],
      guest_users: [],
      user_groups: [{ name: 'SSLVPN_Users' }],
      ldap_servers: [{ name: 'AD-Server' }],
      radius_servers: [{ name: 'Auth-Server' }],
      fortitokens: [{ serial_number: 'FTK001' }],
      administrators: [{ name: 'admin' }],
      admin_profiles: [],
      certificates: [{ name: 'VPN-Cert' }],
      user_id_agents: [{ name: 'extra' }],
    },
  }
  const render = () => {
    harness.resetCursor()
    return nodes(SourceReport({ data, activeSection: 'Users & Auth', exportStatus: '' }))
  }
  const tab = (id) => render().find((node) => node.props.id === id)

  // Initial category is Users & Groups (2 non-empty items: local_users + user_groups)
  assert.equal(tab('category-Users%20%26%20Groups').props.children, 'Users & Groups (2)')
  assert.equal(tab('category-Auth%20Servers').props.children, 'Auth Servers (2)')
  assert.ok(tab('subsection-tab-local_users'))
  assert.ok(tab('subsection-tab-user_groups'))
  // Empty subsections hidden by default
  assert.ok(!tab('subsection-tab-guest_users'))
  // Unmapped Users & Auth subsection falls back to Other
  assert.ok(tab('subsection-tab-user_id_agents'))

  // Remember selected subsection within a category
  tab('subsection-tab-user_groups').props.onClick()
  assert.equal(tab('subsection-tab-user_groups').props['aria-selected'], true)

  // Single-subsection category hides the second row
  tab('subsection-tab-fortitokens').props.onClick()
  assert.ok(!render().some((node) => node.props['aria-label'] === 'Source subsections'))

  // Returning to Users & Groups restores user_groups
  tab('category-Users%20%26%20Groups').props.onClick()
  assert.equal(tab('subsection-tab-user_groups').props['aria-selected'], true)

  // No empty-tabs toggle is offered
  assert.ok(!render().some((node) => node.props.className === 'fw-empty-tabs-toggle'))
  assert.ok(!tab('subsection-tab-guest_users'))

  // Loading a new configuration resets remembered selections
  data = {
    ...data,
    source_digest: 'digest-2',
    sections: {
      local_users: [{ name: 'new_user' }],
      user_groups: [{ name: 'new_group' }],
    },
  }
  render()
  assert.equal(tab('subsection-tab-local_users').props['aria-selected'], true)
})

test('Palo Alto identity categories cover all planned groups and fallback Other', () => {
  const mapping = identityNavigation('Users & Auth', 'palo_alto')
  assert.ok(mapping)
  assert.deepEqual(Object.keys(mapping), [
    'Users & Groups',
    'Auth Servers',
    'Auth Profiles',
    'Identity Connectors',
    'MFA',
    'Administrators',
    'Certificates',
    'Settings',
  ])
  const groups = navigationGroups(['local_users', 'authentication_profiles', 'unmapped_identity'], {}, mapping)
  assert.deepEqual(groups.map((g) => g.label), ['Users & Groups', 'Auth Profiles', 'Other'])
  assert.ok(identityCategories.fortigate['Auth Servers'].includes('ldap_servers'))
})

test('Identity default columns stay compact, preserve false/0/disabled, hide empty columns, and include multi-scope', () => {
  const fgUsers = [
    {
      name: 'vpn_user',
      vdom: 'root',
      authentication_summary: 'Local Password',
      account_status: 'Enabled',
      mfa_summary: 'FortiToken',
      identity_reference_coverage: 'Partial',
      password_configured: true,
      ldap_server: '',
    },
    {
      name: 'legacy_user',
      vdom: 'root',
      authentication_summary: 'Local Password',
      account_status: 'Disabled',
      mfa_summary: 'Disabled',
      identity_reference_coverage: 'Partial',
      password_configured: false,
      ldap_server: '',
    },
  ]
  assert.deepEqual(defaultColumns(fgUsers, 'local_users', 'fortigate'), [
    'name',
    'authentication_summary',
    'account_status',
    'mfa_summary',
  ])
  // Multi-VDOM adds vdom column
  const multiVdomUsers = [fgUsers[0], { ...fgUsers[1], vdom: 'branch' }]
  assert.deepEqual(defaultColumns(multiVdomUsers, 'local_users', 'fortigate'), [
    'name',
    'authentication_summary',
    'account_status',
    'mfa_summary',
    'vdom',
  ])

  // Explicit 0 and false are preserved in default columns
  const fgPolicies = [{
    name: 'strict-pw',
    minimum_length: 0,
    expire_days: 90,
    reuse_password: false,
    identity_reference_coverage: 'Partial',
  }]
  assert.deepEqual(defaultColumns(fgPolicies, 'password_policies', 'fortigate'), [
    'name',
    'minimum_length',
    'expire_days',
    'reuse_password',
  ])

  // Empty optional column is hidden automatically
  const panCerts = [{
    name: 'Admin-HTTPS',
    common_name: '',
    certificate_expiration: '2027-06-15T00:00:00+00:00',
    certificate_status: 'Within Validity Period',
    identity_reference_coverage: 'Partial',
  }]
  assert.deepEqual(defaultColumns(panCerts, 'certificates', 'palo_alto'), [
    'name',
    'certificate_expiration',
    'certificate_status',
  ])

  // Reset columns (undefined) restores new defaults; saved customization survives
  const allCols = rowColumns(fgUsers, 'local_users', 'fortigate')
  const defaults = defaultColumns(fgUsers, 'local_users', 'fortigate')
  assert.deepEqual(restoreColumnSelection(['password_configured'], allCols, defaults), ['name', 'password_configured'])
  assert.deepEqual(restoreColumnSelection(undefined, allCols, defaults), defaults)
})

test('Identity status text preserves neutral disabled accounts and certificate warnings', () => {
  assert.equal(inventoryCellTone('account_status', 'Enabled', 'local_users'), null)
  assert.equal(inventoryCellTone('account_status', 'Disabled', 'local_users'), 'muted')
  assert.equal(inventoryCellTone('account_status', 'Unverified', 'local_users'), 'muted')
  assert.equal(inventoryCellTone('account_status', 'N/A', 'local_users'), 'muted')
  assert.equal(inventoryCellTone('mfa_summary', 'Disabled', 'local_users'), 'muted')
  assert.equal(inventoryCellTone('certificate_status', 'Within Validity Period', 'certificates'), null)
  assert.equal(inventoryCellTone('certificate_status', 'Expiring Soon', 'certificates'), 'warn')
  assert.equal(inventoryCellTone('certificate_status', 'Not Yet Valid', 'certificates'), 'warn')
  assert.equal(inventoryCellTone('certificate_status', 'Expired', 'certificates'), 'deny')
  assert.equal(inventoryCellTone('certificate_status', 'Unverified', 'certificates'), 'muted')

  // Disabled accounts do not get red row background
  assert.equal(rowSemanticClass({ status: 'disable', disabled: 'yes' }, 'local_users'), '')
  assert.equal(rowSemanticClass({ status: 'disable' }, 'guest_users'), '')
  assert.equal(rowSemanticClass({ status: 'disable' }, 'administrators'), '')
  // Policy actions are coloured in the cell, not the row; disabled interfaces remain neutral.
  assert.equal(rowSemanticClass({ action: 'deny' }, 'policies'), '')
  assert.equal(rowSemanticClass({ status: 'disable' }, 'interfaces'), '')
})

test('CertificateLifecycle renders status counts and subtype tabs classify all certificate states', async () => {
  const { CertificateLifecycle } = await vite.load('/src/features/report/identity/CertificateLifecycle.tsx')
  const tabs = subtypeFilterTabs('certificates', [
    { name: 'c1', certificate_status: 'Within Validity Period' },
    { name: 'c2', certificate_status: 'Expiring Soon' },
    { name: 'c3', certificate_status: 'Expired' },
    { name: 'c4', certificate_status: 'Unverified' },
  ])
  assert.equal(tabs[0].label, 'All certificates')
  assert.equal(tabs[0].count, 4)
  assert.equal(tabs.find((t) => t.id === 'Expiring Soon')?.count, 1)
  const html = renderToStaticMarkup(createElement(CertificateLifecycle, {
    options: tabs,
    value: 'all',
    onChange() {},
  }))
  assert.match(html, /Within Validity Period/)
  assert.match(html, /Expiring Soon/)
  assert.match(html, /Expired/)
  assert.match(html, /Certificate status/)
})

test('Identity detail groups structure fields and never expose credentials or raw internal metadata', () => {
  const adminRow = {
    name: 'netadmin',
    vdom: 'root',
    object_id: 'identity-' + 'a'.repeat(32),
    identity_reference_coverage: 'Partial',
    identity_reference_count: 2,
    identity_dependencies: [{ configured_name: 'Corporate-RADIUS' }],
    access_profile: 'Network Admin',
    access_profile_status: 'Resolved',
    authentication_summary: 'RADIUS · Corporate-RADIUS',
    mfa_summary: 'Unverified',
    trusted_hosts_summary: 'Restricted',
    configured_trusted_hosts: ['192.168.10.0/24'],
    configured_permissions: [{ area: 'Network', configured_access: 'Read / Write' }],
    password: 'SECRET_PASSWORD',
    secret: 'SHARED_SECRET',
  }
  const groups = detailGroups(adminRow, 'administrators', 'fortigate')
  const titles = groups.map((g) => g.title)
  assert.ok(titles.includes('Access Configuration'))
  assert.ok(titles.includes('Trusted Hosts'))
  assert.ok(titles.includes('Configured Administrative Permissions'))
  const allFields = groups.flatMap((g) => g.fields.map(([k]) => k))
  assert.ok(!allFields.includes('password'))
  assert.ok(!allFields.includes('secret'))
  assert.ok(!allFields.includes('object_id'))
  assert.ok(!allFields.includes('identity_dependencies'))
})

test('FSSO group inventory uses derived labels but retains full identifiers for detail and CSV', () => {
  const row = {
    name: 'CN=Team,OU=Security,DC=Example,DC=Org', vdom: 'root',
    directory_group_name: 'Team', directory_location: 'Security', directory_domain: 'example.org',
    directory_policy_count: 0, server_name: 'dc', identity_reference_coverage: 'Partial',
  }
  const defaults = defaultColumns([row], 'fsso_groups', 'fortigate')
  assert.deepEqual(defaults, ['directory_group_name', 'directory_location', 'directory_domain', 'server_name', 'directory_policy_count'])
  assert.ok(rowColumns([row], 'fsso_groups', 'fortigate').includes('name'))
  assert.equal(tableColumnLabel('name', 'fsso_groups', 'fortigate'), 'Distinguished Name / Identifier')
  assert.equal(tableColumnLabel('server_name', 'fsso_groups', 'fortigate'), 'FSSO Agent')
  const fields = detailGroups(row, 'fsso_groups', 'fortigate').flatMap(group => group.fields)
  assert.ok(fields.some(([key, value]) => key === 'name' && value === row.name))
  assert.ok(csvColumnsForRows(defaults, [row], 'fsso_groups').includes('name'))
  assert.ok(csvColumnsForRows(defaults, [row], 'fsso_groups').includes('vdom'))
  assert.ok(defaultColumns([{ name: row.name, server_name: 'dc', identity_reference_coverage: 'Partial' }], 'fsso_groups', 'fortigate').includes('name'))
})
