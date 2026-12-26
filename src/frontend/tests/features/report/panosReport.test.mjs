import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as presentation from '../../../src/features/report/reportPresentation.ts'
import { defaultColumns, detailGroups, fieldLabel, reportSections, rowColumns } from '../../../src/features/report/reportPresentation.ts'
import { createHookHarness, createSharedVite, loadSourceReport, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('overview counts string references as well as structured reference rows', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  for (const refs of [['first', 'second'], [{ reference: 'first' }, { reference: 'second' }], []]) {
    const html = renderToStaticMarkup(createElement(SourceReport, {
      data: { vendor: 'palo_alto', sections: { unresolved_references: refs } },
      excelProfile: 'full', onExcelProfileChange() {}, exporting: false, exportStatus: '', onExport() {},
    })).replace(/<!-- -->/g, '')
    assert.match(html, new RegExp(`Unresolved Refs[\\s\\S]*?<strong class="fw-summary-tile-value">${refs.length}</strong>`))
  }
})

test('overview shows unresolved reference count before deferred rows are loaded', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const html = renderToStaticMarkup(createElement(SourceReport, {
    data: { vendor: 'palo_alto', deferred_sections: { unresolved_references: 42 },
      sections: { unresolved_references: [] } },
    exportStatus: '',
  })).replace(/<!-- -->/g, '')
  assert.match(html, /Unresolved Refs[\s\S]*?<strong class="fw-summary-tile-value">42<\/strong>/)
})

test('PAN-OS rule columns and details distinguish source order, position, UUID and disabled state', () => {
  const policy = { name: 'disabled-rule', rule_order: 1, policy_id: 502, source_order: 502,
    rule_uuid: 'native-uuid', scope: 'vsys:vsys1', from_zones: ['trust'], to_zones: ['untrust'],
    source_addresses: ['192.0.2.0/24'], destination_addresses: ['198.51.100.0/24'], application: ['ssl'],
    services: ['application-default'], disabled: 'yes', action: 'allow', log_end: 'no',
    device_group: null, device_serial: null, profile_setting: { groups: ['profiles'] } }
  const before = structuredClone(policy)
  const columns = defaultColumns([policy], 'policies', 'palo_alto')
  for (const key of ['rule_order', 'source_addresses', 'destination_addresses', 'from_zones', 'to_zones', 'application', 'services', 'disabled']) assert.ok(columns.includes(key), key)
  for (const key of ['policy_id', 'device_group', 'device_serial']) assert.ok(!columns.includes(key), key)
  assert.ok(!rowColumns([policy], 'policies', 'palo_alto').includes('policy_id'))
  const fields = detailGroups(policy, 'policies', 'palo_alto').flatMap((group) => group.fields)
  assert.ok(!fields.some(([key]) => key === 'policy_id'))
  assert.equal(fields.find(([key]) => key === 'source_order')[1], 502)
  assert.equal(fields.find(([key]) => key === 'rule_uuid')[1], 'native-uuid')
  assert.equal(fields.find(([key]) => key === 'log_end')[1], 'no')
  assert.equal(fieldLabel('rule_order'), 'Rule position')
  assert.equal(fieldLabel('source_order'), 'Source inventory order')
  assert.equal(fieldLabel('rule_uuid'), 'Rule UUID')
  assert.deepEqual(policy, before)
  const nat = { ...policy, source_translation: { translated_address: '203.0.113.1' },
    destination_translation: { translated_address: '198.51.100.2' }, service: 'any' }
  const natColumns = defaultColumns([nat], 'nat', 'palo_alto')
  for (const key of ['source_addresses', 'destination_addresses', 'source_translation', 'destination_translation', 'service', 'disabled']) assert.ok(natColumns.includes(key), key)
})

test('PAN-OS parsed collections, proxy IDs and every source inventory record stay reachable', () => {
  const inventory = Array.from({ length: 205 }, (_, index) => ({ name: `record-${index}`, values: { setting: index } }))
  const groups = reportSections({ tags: [{}], zones: [{}], security_profile_groups: [{}], schedules: [{ name: 'office', recurring: { daily: ['08:00-17:00'] } }],
    default_security_rules: [{}], ike_crypto_profiles: [{}], ipsec_crypto_profiles: [{}], vpn_phase2: [{ name: 'proxy', tunnel: 'vpn', local: '192.0.2.0/24', remote: '198.51.100.0/24' }],
    source_inventory: inventory, extraction_coverage: [{ domain: 'application', status: 'SOURCE_ONLY' }] })
  const section = (key) => groups.find((group) => group.subsections.some((item) => item.key === key))
  assert.equal(section('tags').label, 'Objects')
  assert.equal(section('default_security_rules').label, 'Policies & NAT')
  assert.equal(section('ike_crypto_profiles').label, 'VPN')
  assert.equal(section('source_inventory').label, 'Diagnostics & Coverage')
  const rows = section('source_inventory').subsections.find((item) => item.key === 'source_inventory').rows
  assert.equal(rows.length, 205)
  assert.equal(rows.at(-1).values.setting, 204)
  assert.ok(defaultColumns([{ name: 'office', recurring: { daily: ['08:00-17:00'] } }], 'schedules', 'palo_alto').includes('recurring'))
  assert.ok(defaultColumns([{ name: 'proxy', local: '192.0.2.0/24', remote: '198.51.100.0/24' }], 'vpn_phase2', 'palo_alto').includes('local'))
})

test('PAN-OS Panorama scopes and explicit policy targets remain visible', () => {
  const scopes = [{ name: 'group', kind: 'device_group', devices: [{ name: 'serial' }], authorization_code_configured: true }]
  const groups = reportSections({ panorama_scopes: scopes }, {}, 'palo_alto')
  assert.equal(groups[0].label, 'System & Logs')
  const columns = defaultColumns(scopes, 'panorama_scopes', 'palo_alto')
  for (const key of ['kind', 'devices']) assert.ok(columns.includes(key))
  assert.ok(!columns.includes('authorization_code_configured'))
  assert.ok(rowColumns(scopes, 'panorama_scopes', 'palo_alto').includes('authorization_code_configured'))
  assert.ok(defaultColumns([{ name: 'rule', target: { negate: 'no' } }], 'policies', 'palo_alto').includes('target'))
  const interfaces = [{ name: 'ae1', lacp: { enable: 'yes' }, ipv6_router_advertisement_enable: 'yes' }]
  assert.ok(!defaultColumns(interfaces, 'interfaces', 'palo_alto').includes('lacp'))
  assert.ok(rowColumns(interfaces, 'interfaces', 'palo_alto').includes('lacp'))
})

test('PAN-OS portal, URL inline and coverage fields remain available to CSV export', async () => {
  const originalDocument = globalThis.document
  const originalCreateObjectURL = URL.createObjectURL
  let exported
  try {
    globalThis.document = { body: { appendChild() {}, removeChild() {} }, createElement: () => ({ click() {} }) }
    URL.createObjectURL = (blob) => { exported = blob; return 'blob:test' }
    const portal = { name: 'portal', local_interface: 'ethernet1/1', local_ip: '192.0.2.10',
      client_authentication: [{ authentication_profile: 'auth-sequence' }] }
    const portalColumns = defaultColumns([portal], 'globalprotect_portals', 'palo_alto')
    for (const key of ['local_interface', 'local_ip', 'client_authentication']) assert.ok(portalColumns.includes(key), key)
    presentation.downloadCsvRows(portalColumns, [portal], 'portals.csv')
    let csv = await exported.text()
    assert.ok(csv.includes('ethernet1/1'))
    assert.ok(csv.includes('Client Authentication'))

    const profile = { name: 'url-profile', local_inline_cat: 'local-control', cloud_inline_cat: 'cloud-control' }
    const profileColumns = defaultColumns([profile], 'url_filtering_profiles', 'palo_alto')
    for (const key of ['local_inline_cat', 'cloud_inline_cat']) assert.ok(profileColumns.includes(key), key)
    presentation.downloadCsvRows(profileColumns, [profile], 'url-filtering.csv')
    csv = await exported.text()
    assert.ok(csv.includes('local-control'))
    assert.ok(csv.includes('cloud-control'))

    const serviceCoverage = { domain: 'service', source_records: 86, typed_objects: 86, status: 'EXTRACTED' }
    const coverageColumns = defaultColumns([serviceCoverage], 'extraction_coverage', 'palo_alto')
    presentation.downloadCsvRows(coverageColumns, [serviceCoverage], 'coverage.csv', undefined, 'extraction_coverage')
    csv = await exported.text()
    assert.ok(csv.includes('service'))
    assert.equal((csv.match(/86/g) ?? []).length, 2)
    assert.ok(csv.includes('Extracted'))
  } finally {
    globalThis.document = originalDocument
    URL.createObjectURL = originalCreateObjectURL
  }
})

test('PAN-OS topology CSV includes stable edges, parent IDs, and unresolved warnings', async () => {
  const originalDocument = globalThis.document
  const originalCreateObjectURL = URL.createObjectURL
  let exported
  try {
    globalThis.document = { body: { appendChild() {}, removeChild() {} }, createElement: () => ({ click() {} }) }
    URL.createObjectURL = (blob) => { exported = blob; return 'blob:topology' }
    const row = { name: 'tunnel.10', kind: 'tunnel', scope: 'device:fw', topology_id: 'if-tunnel',
      topology_parent_id: null, topology_child_count: 1, topology_depth: 0, topology_relation_type: null,
      topology_issues: ['Configured IKE gateway is missing'],
      topology_relationships: [{ source_id: 'vpn-a', target_id: null, relation_type: 'ipsec-ike-gateway', status: 'UNRESOLVED', target_name: 'ike-a' }] }
    const columns = [...new Set([...defaultColumns([row], 'interface_topology', 'palo_alto'),
      'topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth',
      'topology_relation_type', 'topology_issues', 'topology_relationships'])]
    presentation.downloadCsvRows(columns, [row], 'panos_topology.csv')
    const csv = await exported.text()
    assert.ok(csv.includes('Topology ID'))
    assert.ok(csv.includes('if-tunnel'))
    assert.ok(csv.includes('UNRESOLVED'))
    assert.ok(csv.includes('ike-a'))
  } finally {
    globalThis.document = originalDocument
    URL.createObjectURL = originalCreateObjectURL
  }
})

test('report preserves safe authentication metadata while hiding credential values at every nesting level', () => {
  const row = { name: 'gateway', password: 'PASSWORD_SENTINEL', private_key: 'PRIVATE_SENTINEL',
    password_label: 'Password prompt', save_user_credentials: '1', user_credential_or_client_cert_required: 'no',
    client_authentication: [{ auto_retrieve_passcode: 'no', 'password-label': 'Password prompt',
      'domain-credentials': '', 'save-user-credentials': '1', password: 'NESTED_SENTINEL' }],
    additional_settings: { 'password-label': { password: 'MALFORMED_SENTINEL' }, token: 'TOKEN_SENTINEL' } }
  const safe = presentation.safeValue(row)
  assert.equal(safe.password_label, 'Password prompt')
  assert.equal(safe.save_user_credentials, '1')
  assert.equal(safe.user_credential_or_client_cert_required, 'no')
  assert.equal(safe.client_authentication[0]['password-label'], 'Password prompt')
  assert.equal(safe.client_authentication[0]['domain-credentials'], '')
  assert.ok(!JSON.stringify(safe).includes('SENTINEL'))
  assert.ok(rowColumns([row], 'globalprotect_gateways', 'palo_alto').includes('password_label'))
  const fields = detailGroups(row, 'globalprotect_gateways', 'palo_alto').flatMap((group) => group.fields)
  assert.equal(fields.find(([key]) => key === 'password_label')[1], 'Password prompt')
  const groups = reportSections({ globalprotect_gateways: [row] })
  assert.equal(groups[0].rows[0].password_label, 'Password prompt')
  assert.ok(!JSON.stringify(groups).includes('SENTINEL'))
  const nested = presentation.safeValue({ client_authentication: [{ raw_extra: { 'password-label': 'Password prompt' },
    additional_settings: { 'password-label': 'Password prompt', 'user-credential-or-client-cert-required': 'no',
      password: 'NESTED_SENTINEL' } }] })
  assert.equal(nested.client_authentication[0].additional_settings['password-label'], 'Password prompt')
  assert.equal(nested.client_authentication[0].additional_settings['user-credential-or-client-cert-required'], 'no')
  assert.ok(!Object.hasOwn(nested.client_authentication[0], 'raw_extra'))
  assert.ok(!JSON.stringify(nested).includes('SENTINEL'))
})

test('PAN-OS overview stays clean without repeating extraction coverage banners', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const html = renderToStaticMarkup(createElement(SourceReport, {
    data: { vendor: 'palo_alto', records_total: 205, records_returned: 200, records_truncated: true,
      summary: { source_only_count: 2, unsupported_count: 2, partial_count: 3 },
      sections: { extraction_coverage: [{ domain: 'application', status: 'SOURCE_ONLY' }],
        source_inventory: Array.from({ length: 205 }, (_, index) => ({ name: `record-${index}` })) } },
    excelProfile: 'full', onExcelProfileChange() {}, exporting: false, exportStatus: '', onExport() {},
  }))
  const text = html.replace(/<!-- -->/g, '')
  assert.doesNotMatch(text, /2 source-only records|3 partial records|Review Extraction for/)
  assert.doesNotMatch(text, /report-tabs/)
  assert.match(text, /Unsupported[\s\S]*?<strong class="fw-summary-tile-value">2<\/strong>/)
})

test('switching from scoped inventory to aggregate coverage does not filter away coverage rows', () => {
  const { hooks, resetCursor } = createHookHarness()
  const exports = loadSourceReport(hooks)
  const data = { vendor: 'palo_alto', sections: { extraction_coverage: [{ domain: 'application', status: 'SOURCE_ONLY' }],
    source_inventory: [{ name: 'a', scope: 'device:fw' }] } }
  const render = () => {
    resetCursor()
    return nodes(exports.SourceReport({ data, activeSection: 'Diagnostics & Coverage', excelProfile: 'full', onExcelProfileChange() {}, exporting: false, exportStatus: '', onExport() {} }))
  }
  render().find((node) => node.props.id === 'subsection-tab-source_inventory').props.onClick()
  render().find((node) => node.props['aria-label'] === 'Filter report scope').props.onChange({ target: { value: 'device:fw' } })
  render().find((node) => node.props.id === 'subsection-tab-extraction_coverage').props.onClick()
  const tree = render()
  assert.ok(!tree.some((node) => node.props['aria-label'] === 'Filter report scope'))
  const table = tree.find((node) => typeof node.type === 'function' && node.type.name === 'SourceRowsTable')
  assert.equal(table.props.rows.length, 1)
  assert.equal(table.props.rows[0].domain, 'application')
})


test('PAN-OS compact defaults preserve scope and summarize additional match conditions', () => {
  const row = { rule_order: 1, source_order: 14, name: 'rule', from_zones: ['trust'],
    to_zones: ['untrust'], source_addresses: ['any'], source: ['any'],
    source_interfaces: ['trust'], destination_addresses: ['any'], destination: ['any'],
    destination_interfaces: ['untrust'], application: ['ssl'], services: ['application-default'],
    service: ['application-default'], action: 'allow', disabled: 'no', source_user: ['alice'],
    target: { tags: ['production'] }, rule_uuid: 'native-id', scope: 'device-group:dg',
    rulebase_position: 'pre', device_group: 'dg', match_conditions: 'Users: alice; Target: Tags: production' }
  const available = rowColumns([row], 'policies', 'palo_alto')
  const defaults = defaultColumns([row], 'policies', 'palo_alto', available)
  assert.deepEqual(defaults, ['rule_order', 'name', 'scope', 'rulebase_position', 'from_zones', 'source_addresses',
    'to_zones', 'destination_addresses', 'application', 'services', 'action', 'disabled', 'match_conditions'])
  for (const key of ['source', 'destination', 'service', 'source_interfaces', 'destination_interfaces', 'source_order', 'rule_uuid']) assert.ok(!available.includes(key), key)
  for (const key of ['source_user', 'target']) {
    assert.ok(available.includes(key))
    assert.ok(!defaults.includes(key))
  }
  const nat = { ...row, source_translation: { translation_type: 'static-ip' },
    destination_translation: { translated_address: '192.0.2.10' },
    source_translation_display: 'static-ip; Address: 198.51.100.10',
    destination_translation_display: 'Static; Address: 192.0.2.10' }
  const natColumns = defaultColumns([nat], 'nat', 'palo_alto')
  assert.ok(natColumns.includes('source_translation_display') && natColumns.includes('destination_translation_display'))
  assert.ok(!natColumns.includes('source_translation') && !natColumns.includes('destination_translation'))
})
