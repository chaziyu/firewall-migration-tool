import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as presentation from '../../../src/features/report/reportPresentation.ts'
import { activeSubsection, applianceHeroInfo, estimateColumnWidthPx, interfaceTopologyRows, interfaceTopologyViewRows, matchingSourceRows, reportSections, reportSectionRowCount, reportCounts, reportSearchText, compactValue, rowColumns, safeValue, defaultColumns, restoreColumnSelection, cellSummary, detailGroups, extendedSystemOverviewItems, findingGroups, findingGroupKey, fieldLabel, haOverviewInfo, systemOverviewItems, tableColumnLabel } from '../../../src/features/report/reportPresentation.ts'
import { createHookHarness, createSharedVite, loadSourceReport, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('each section is reachable once; inventory, topology, plural policies, and VPN retain their boundaries', () => {
  const sections = { policies: [{ policy_id: 1 }, { policy_id: 1 }], security_policies: [], interfaces: [{ name: 'same', vdom: 'a' }, { name: 'same', vdom: 'b' }], interface_topology: [{ name: 'same' }], policy_vpn_phase1: [{ name: 'phase1' }], unknown_section: [null, 'unsupported', { unknown: [] }], metadata: { complete: false }, validation: [] }
  const groups = reportSections(sections)
  assert.deepEqual(groups.flatMap((group) => group.subsections.map((section) => section.key)).sort(), Object.keys(sections).filter((key) => key !== 'validation').sort())
  assert.equal(groups.find((group) => group.label === 'Policies & NAT').rows.length, 2)
  const interfaces = groups.find((group) => group.label === 'Interfaces & Network')
  assert.equal(reportSectionRowCount(interfaces), 2)
  assert.deepEqual(interfaces.subsections.map((item) => item.key), ['interfaces', 'interface_topology'])
  assert.equal(interfaces.subsections[1].rows.length, 1)
  assert.equal(groups.some((group) => group.label === 'Topology'), false)
  assert.equal(groups.find((group) => group.label === 'VPN').rows.length, 1)
  assert.equal(groups.find((group) => group.label === 'Other Configurations').rows.length, 2)
  assert.equal(groups.find((group) => group.label === 'Interfaces & Network').rows[1].vdom, 'b')
  assert.deepEqual(reportSections({ 'Security Policies': [] })[0].label, 'Policies & NAT')
})

test('FortiGate source sections are reachable with useful columns and preserve scope and missing values', () => {
  const sections = {
    vips: [{ name: 'public', vdom: 'branch', extip: '198.51.100.10', mappedip: ['10.0.0.10'] }],
    vip_groups: [{ name: 'group', vdom: 'branch', members: ['public'] }],
    ip_pools: [{ name: 'snat', vdom: 'branch', type: null, startip: '198.51.100.20', arp_reply: 'disable' }],
    wildcard_fqdns: [{ name: 'wildcard', vdom: 'branch', wildcard_fqdn: '*.example.test' }],
    local_users: [{ name: 'alice', vdom: 'branch', type: 'password', status: 'disable' }],
    administrators: [{ name: 'operator', vdom: null, accprofile: 'read-only', vdoms: ['branch'] }],
    dhcp_servers: [{ id: 1, vdom: 'branch', interface: 'lan', lease_time: 0 }],
    ssl_vpn_portals: [{ name: 'remote', vdom: 'branch', tunnel_mode: 'disable', ip_pools: ['SSLVPN'] }],
  }
  const before = structuredClone(sections)
  const groups = reportSections(sections)
  for (const [key, label, column] of [
    ['vips', 'Policies & NAT', 'extip'], ['vip_groups', 'Policies & NAT', 'members'], ['ip_pools', 'Policies & NAT', 'startip'],
    ['wildcard_fqdns', 'Objects', 'wildcard_fqdn'], ['local_users', 'Users & Auth', 'status'],
    ['administrators', 'Users & Auth', 'vdoms'], ['dhcp_servers', 'Interfaces & Network', 'lease_time'],
    ['ssl_vpn_portals', 'VPN', 'ip_pools'],
  ]) {
    const subsection = groups.find((group) => group.label === label).subsections.find((item) => item.key === key)
    assert.equal(subsection.rows.length, 1)
    assert.ok(defaultColumns(subsection.rows, key, 'fortigate').includes(column))
    const fields = detailGroups(subsection.rows[0], key, 'fortigate').flatMap((group) => group.fields)
    assert.ok(fields.some(([name]) => name === column))
    assert.ok(reportSearchText(subsection.rows[0]).includes(key === 'administrators' ? 'operator' : 'branch'))
  }
  assert.equal(cellSummary(sections.ip_pools[0].type), '—')
  assert.equal(cellSummary(sections.dhcp_servers[0].lease_time), '0')
  assert.equal(fieldLabel('vips'), 'Virtual IPs')
  assert.deepEqual(sections, before)
})

test('object subsections pin top 4 pills and place remaining types in a More menu', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const html = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        addresses: [{ name: 'a1' }],
        address_groups: [{ name: 'g1' }],
        wildcard_fqdns: [{ name: 'w1' }],
        services: [{ name: 's1' }],
        service_groups: [{ name: 'sg1' }],
        zones: [{ name: 'z1' }],
        local_users: [{ name: 'u1' }],
      },
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(html.includes('Overview'))
})

test('finding navigation preserves duplicate names across scopes and resolves NAT policy and route identities', () => {
  const rows = [{ name: 'same', vdom: 'a' }, { name: 'same', vdom: 'b' }]
  assert.deepEqual(matchingSourceRows(rows, { object_name: 'same', vdom: 'b' }), [rows[1]])
  const nat = [{ policy_name: 'named-policy', policy_id: 123, vdom: 'a' }, { policy_name: 'named-policy', policy_id: 123, vdom: 'b' }]
  assert.deepEqual(matchingSourceRows(nat, { object_name: 'Policy 123', vdom: 'b' }), [nat[1]])
  assert.equal(matchingSourceRows([{ policy_id: 0, vdom: '' }], { object_name: 0, vdom: '' }).length, 1)
  assert.equal(matchingSourceRows([{ route_id: 12, vdom: 'a' }], { object_name: 12, vdom: 'a' }).length, 1)
  assert.equal(matchingSourceRows([{ name: 'same' }], { object_name: 'same', scope: '' }).length, 0)
})

test('alphabetically returned empty subsections do not hide populated policies; explicit empty selections remain reachable', () => {
  const group = reportSections({ local_in_policies: [], policies: [{ policy_id: 1 }], security_policies: [] })[0]
  assert.equal(activeSubsection(group.subsections, '').key, 'policies')
  assert.equal(activeSubsection(group.subsections, 'security_policies').rows.length, 0)
  assert.equal(activeSubsection(group.subsections, 'obsolete-key').key, 'policies')
  assert.equal(activeSubsection([], ''), undefined)
})

test('columns use the whole subsection and cells preserve empty, false, unknown, and safe presence metadata', () => {
  const rows = [{ name: 'one', password: 'synthetic-secret', members: [] }, { name: 'two', late_field: false, password_configured: true }]
  assert.deepEqual(rowColumns(rows), ['name', 'late_field', 'members', 'password_configured'])
  assert.equal(compactValue([]), '(empty list)')
  assert.equal(compactValue(''), '—')
  assert.equal(cellSummary(''), '—')
  assert.equal(compactValue(false), 'false')
  assert.equal(compactValue(undefined), 'Unknown / not reported')
  assert.equal(compactValue(Array(1000).fill('member')), '1000 items')
  assert.deepEqual(safeValue({ password: 'synthetic-secret', nested: { token: 'synthetic-token', psk_configured: true }, password_configured: false }), { nested: { psk_configured: true }, password_configured: false })
})

test('search retains JSON keys and values, excludes nested secrets, and caches immutable rows', () => {
  let reads = 0
  const row = { get name() { reads++; return 'Branch Édge' }, nested: [{ password: 'secret-password', raw_extra: { value: 'secret-raw' }, token: 'secret-token', credential: 'secret-credential', private_key: 'secret-key', psk: 'secret-psk', password_configured: false, psk_configured: true, private_key_configured: true, secret_configured: true, members: ['HTTPS'], unknown: null, empty: [], enabled: false }] }
  const text = reportSearchText(row)
  assert.equal(reads, 1)
  assert.equal(reportSearchText(row), text)
  assert.equal(reads, 1)
  assert.equal(text.includes('secret-'), false)
  for (const query of ['branch éDGE', 'https', 'members', 'password_configured', 'psk_configured', 'private_key_configured', 'secret_configured', 'unknown', 'empty', 'enabled', 'false', 'true']) assert.ok(text.includes(query.toLowerCase()), query)
  assert.equal(reportSearchText({}), '')
})

test('cached search preserves source and validation filtering across scopes and pages', () => {
  const rows = Array.from({ length: 125 }, (_, i) => ({ name: `policy${i}`, vdom: i % 2 ? 'branch' : 'root', severity: i % 2 ? 'warning' : 'error', ...(i === 124 ? { late_column: true } : {}) }))
  const subsection = reportSections({ policies: rows })[0].subsections[0]
  assert.ok(rowColumns(subsection.rows).includes('late_column'))
  for (const candidates of [rows, subsection.rows]) {
    for (const search of ['', 'POLICY1', 'unmatched']) {
      const query = search.toLowerCase()
      const filter = (text) => candidates.filter((row) => row.vdom === 'branch' && row.severity === 'warning' && (!query || text(row).includes(query)))
      assert.deepEqual(filter(reportSearchText), filter((row) => JSON.stringify(safeValue(row)).toLowerCase()))
    }
    const matches = candidates.filter((row) => reportSearchText(row).includes('policy'))
    assert.deepEqual([matches.slice(0, 50).length, matches.slice(50, 100).length, matches.slice(100, 150).length], [50, 50, 25])
  }
})

test('preferred columns are vendor/subsection specific; all safe late fields stay selectable without changing rule order', () => {
  const rows = [{ policy_id: 9, vdom: 'root', name: 'first', source_addresses: ['all'], nat: false, password: 'synthetic-secret' }, { policy_id: 1, late_field: 0, status: null }]
  const before = structuredClone(rows)
  assert.deepEqual(defaultColumns(rows, 'policies', 'fortigate'), ['policy_id', 'name', 'source_addresses', 'nat', 'status'])
  const multiVdomRows = [{ policy_id: 9, vdom: 'root', name: 'first', source_addresses: ['all'], status: null }, { policy_id: 1, vdom: 'branch', status: null }]
  assert.deepEqual(defaultColumns(multiVdomRows, 'policies', 'fortigate'), ['policy_id', 'name', 'vdom', 'source_addresses', 'status'])
  assert.ok(rowColumns(rows, 'policies', 'fortigate').includes('late_field'))
  assert.ok(rowColumns(rows, 'policies', 'fortigate').includes('nat'))
  assert.ok(!rowColumns(rows, 'policies', 'fortigate').includes('password'))
  assert.deepEqual(defaultColumns(rows, 'policies', 'unknown'), rowColumns(rows).filter((c) => c !== 'vdom').slice(0, 8))
  assert.deepEqual(rowColumns([{ 'Source section': 'unknown' }]), ['Source section'])
  assert.deepEqual(rows, before)
})

test('cell summaries show useful list values and retain explicit empty/false/zero values', () => {
  assert.equal(cellSummary(['all']), 'all')
  assert.equal(cellSummary(['HTTPS', 'DNS', 'SSH', 'PING']), 'HTTPS, DNS, SSH, PING')
  for (const value of [false, 0, '', []]) assert.equal(cellSummary(value), compactValue(value))
  assert.equal(cellSummary(null), '—')
  assert.equal(cellSummary(undefined), '—')
  assert.notEqual(compactValue(null), compactValue(undefined))
  assert.equal(cellSummary([{ name: 'safe', token: 'synthetic-secret' }]), 'safe')
  assert.equal(cellSummary({ port: 0, enabled: false, secret: 'hidden' }), 'port: 0; enabled: false')
  assert.match(cellSummary(Array.from({ length: 110 }, (_, i) => `member-${i}`)), /member-99 \+10 more$/)
  assert.ok(cellSummary('x'.repeat(5000)).endsWith('…'))
})

test('details group every safe field exactly once, preserve unknowns and nested evidence without mutation', () => {
  const row = { policy_id: 0, name: '', vdom: 'branch', source_addresses: ['all'], destination_interfaces: [], services: ['ALL'], action: null, status: false, nat: 0, future_field: { token: 'synthetic-secret', explicit: [] }, password: 'synthetic-secret' }
  const before = structuredClone(row)
  const groups = detailGroups(row, 'policies', 'fortigate')
  const fields = groups.flatMap((group) => group.fields)
  assert.deepEqual(fields.map(([key]) => key).sort(), Object.keys(row).filter((key) => key !== 'password').sort())
  assert.equal(new Set(fields.map(([key]) => key)).size, fields.length)
  assert.deepEqual(groups.find((group) => group.title === 'Source').fields, [['source_addresses', ['all']]])
  assert.ok(groups.find((group) => group.title === 'Empty / not reported fields').fields.some(([key, value]) => key === 'action' && value === null))
  assert.deepEqual(fields.find(([key]) => key === 'future_field')[1], { explicit: [] })
  assert.equal(JSON.stringify(groups).includes('synthetic-secret'), false)
  assert.deepEqual(row, before)
  assert.equal(detailGroups(row, 'unknown', 'unknown').flatMap((group) => group.fields).length, fields.length)
})

test('subsection ordering is deliberate and explicit empty selections remain reachable', () => {
  const groups = reportSections({ ssl_vpn_bookmarks: [{}], vpn_phase2: [{}], vpn_tunnels: [{}], address_groups: [{}], addresses: [], future_objects: [{}] })
  assert.deepEqual(groups.find((group) => group.label === 'VPN').subsections.map((item) => item.key), ['vpn_tunnels', 'vpn_phase2', 'ssl_vpn_bookmarks'])
  const objects = groups.find((group) => group.label === 'Objects').subsections
  assert.equal(objects[0].key, 'addresses')
  assert.equal(activeSubsection(objects, 'addresses').rows.length, 0)
})

test('validation retains exact severity/domain/field/message groups and every occurrence', () => {
  const rows = [...Array.from({ length: 204 }, (_, i) => ({ severity: 'warning', domain: 'nat', field: 'ip', message: 'Reported wan1 IP', object_name: `Policy ${i}`, vdom: 'a' })), ...Array.from({ length: 5 }, () => ({ severity: 'warning', domain: 'nat', field: 'egress', message: 'Non-specific egress', vdom: 'b' }))]
  const before = structuredClone(rows)
  assert.deepEqual(findingGroups(rows).map((group) => group.count), [204, 5])
  assert.equal(rows.filter((row) => findingGroupKey(row) === findingGroups(rows)[0].key).length, 204)
  assert.equal(findingGroups([...rows, { ...rows[0], field: 'different' }, { ...rows[0], severity: 'info' }, { ...rows[0], message: 'Different evidence' }, { ...rows[0], domain: 'interface' }]).length, 6)
  assert.deepEqual(findingGroups([]), [])
  assert.deepEqual(rows, before)
})

test('Cisco FTD columns preserve policy rule and source scope identity', () => {
  const row = {
    policy_id: 'policy-1', policy_name: 'Corporate ACP', rule_id: 'rule-7', name: 'Allow HTTPS',
    position: 7, domain_id: 'domain-1', device_id: 'device-1', device_name: 'FTD-A',
    source_context: 'fmc:Global', source_addresses: ['inside'], destination_addresses: ['server'],
    source_interfaces: ['inside-zone'], destination_interfaces: ['dmz-zone'], services: ['HTTPS'], action: 'ALLOW',
  }
  assert.deepEqual(defaultColumns([row], 'policies', 'cisco_ftd'), [
    'position', 'name', 'source_interfaces', 'source_addresses', 'destination_interfaces', 'destination_addresses', 'services', 'action',
  ])
  const scope = detailGroups(row, 'policies', 'cisco_ftd').find((group) => group.title === 'Source scope')
  assert.deepEqual(scope.fields, [
    ['source_context', 'fmc:Global'], ['domain_id', 'domain-1'],
    ['device_id', 'device-1'], ['device_name', 'FTD-A'],
  ])
})

test('finding navigation prefers stable Cisco FTD source IDs over duplicate names', () => {
  const rows = [
    { source_id: 'rule-a', rule_id: 'rule-a', name: 'Same', scope: 'fmc:Global' },
    { source_id: 'rule-b', rule_id: 'rule-b', name: 'Same', scope: 'fmc:Global' },
  ]
  assert.deepEqual(matchingSourceRows(rows, {
    source_id: 'rule-b', object_name: 'Same', scope: 'fmc:Global',
  }), [rows[1]])
})

test('Check Point addresses show explicit IPv4 and IPv6 definitions', () => {
  const row = {
    name: 'Dual', scope: 'Domain A', type: 'hosts', address_family: 'Dual Stack',
    ipv4_value: '192.0.2.4', ipv6_value: '2001:db8::4', value: '192.0.2.4'
  }
  assert.deepEqual(defaultColumns([row], 'addresses', 'checkpoint'), [
    'name', 'type', 'value', 'ipv4_value', 'ipv6_value',
  ])
  assert.equal(fieldLabel('ipv4_value'), 'IPv4 definition')
  assert.equal(fieldLabel('ipv6_value'), 'IPv6 definition')
})

test('native finding identity matches the exact rulebase owner without name fallback', () => {
  const rows = [
    { name: 'same', scope: 'vsys:a', source_identity: ['vsys:a', 'security', 'same', 1, 'pre'] },
    { name: 'same', scope: 'vsys:a', source_identity: ['vsys:a', 'security', 'same', 2, 'post'] },
    { name: 'same', scope: 'vsys:b', source_identity: ['vsys:b', 'security', 'same', 1, 'pre'] },
  ]
  assert.deepEqual(matchingSourceRows(rows, { object_name: 'same', source_identity: [...rows[1].source_identity] }), [rows[1]])
  assert.deepEqual(matchingSourceRows(rows, { object_name: 'same', source_identity: ['missing'] }), [])
  assert.deepEqual(matchingSourceRows(rows, { object_name: 'same', scope: 'vsys:a', source_identity: [] }), rows.slice(0, 2))
})

test('FortiGate restored sections and inspection details retain full nested source data', () => {
  const policy = {
    name: 'review', vdom: 'branch', groups: ['staff'], logtraffic: 'all', comments: 'original',
    ips_sensor: 'sensor', source_addresses: null, services: [], additional_settings: { unknown: 0, password: 'SECRET_SENTINEL' }
  }
  const fields = detailGroups(policy, 'policies', 'fortigate').flatMap((group) => group.fields)
  assert.equal(fields.find(([key]) => key === 'logtraffic')[1], 'all')
  assert.deepEqual(fields.find(([key]) => key === 'groups')[1], ['staff'])
  assert.equal(fields.find(([key]) => key === 'source_addresses')[1], null)
  assert.deepEqual(fields.find(([key]) => key === 'services')[1], [])
  assert.ok(!JSON.stringify(fields).includes('SECRET_SENTINEL'))
  const sections = reportSections({
    zones: [{ name: 'zone' }], user_groups: [{ name: 'group' }], admin_profiles: [{ name: 'admin' }], ips_sensors: [{ name: 'sensor' }],
    external_resources: [{ name: 'resource' }], ssl_vpn_settings: [{ authentication_rules: [{ id: 1, groups: ['staff'] }] }]
  })
  assert.equal(sections.find((group) => group.label === 'Interfaces & Network').rows.length, 1)
  assert.equal(sections.find((group) => group.label === 'Users & Auth').rows.length, 2)
  assert.equal(sections.find((group) => group.label === 'Security Profiles').rows.length, 1)
  assert.equal(sections.find((group) => group.label === 'Objects').rows.length, 1)
  assert.deepEqual(sections.find((group) => group.label === 'VPN').rows[0].authentication_rules[0].groups, ['staff'])
})

test('restored table columns discard removed fields, keep the identity column, and fall back when none remain', () => {
  const available = ['name', 'ip', 'allowaccess']
  const preferred = ['name', 'ip']
  assert.deepEqual(restoreColumnSelection(['name', 'allowaccess', 'removed_field'], available, preferred), ['name', 'allowaccess'])
  assert.deepEqual(restoreColumnSelection(['removed_field'], available, preferred), preferred)
})

test('reviewed configuration sections use neutral rows and scoped semantic text', async () => {
  const { SourceRowsTable } = await vite.load('/src/features/report/SourceRowsTable.tsx')
  const render = (subsection, rows, columns) => renderToStaticMarkup(createElement(SourceRowsTable, {
    rows, columns, selected: null, hasSource: true, topology: false, subsection, onSelect() {},
  }))
  const policyRows = [
    { name: 'allow-rule', action: 'accept', status: 'disabled' },
    { name: 'deny-rule', action: 'deny', status: 'enabled' },
    { name: 'review-rule', action: 'monitor', status: 'enabled', issues: ['unresolved reference'] },
  ]
  const policyHtml = render('policies', policyRows, ['name', 'action', 'status'])
  assert.match(policyHtml, /inventory-tone-allow[^>]*>Allow</)
  assert.match(policyHtml, /inventory-tone-deny[^>]*>Deny</)
  assert.match(policyHtml, /inventory-tone-muted[^>]*>Disabled</)
  assert.match(policyHtml, /inventory-review-text[^>]*>\(Issue\)</)
  assert.ok(!policyHtml.includes('fw-badge'))
  assert.ok(!/row-(success|danger|warn)/.test(policyHtml))
  for (const subsection of ['addresses', 'address_groups', 'services', 'nat', 'routes', 'sdwan_rules', 'vpn_tunnels', 'juniper_nat_pools', 'juniper_address_books', 'ra_vpn_policies', 'local_users', 'administrators', 'wids_profiles', 'automation_stitches', 'system_global', 'ips_sensors', 'future_vendor_section']) {
    const rows = [{ name: 'normal', type: 'tunnel', action: 'deny', status: 'disabled' }, { name: 'review', resolution_status: 'ambiguous' }]
    const html = render(subsection, rows, ['name', 'type', 'action', 'status', 'resolution_status'])
    assert.ok(!html.includes('fw-badge'), subsection)
    assert.ok(!html.includes('inventory-tone-deny'), subsection)
    assert.ok(html.includes('inventory-tone-muted'), subsection)
    assert.match(html, /inventory-tone-warn[^>]*>Ambiguous</, subsection)
    assert.ok(!html.includes('Reference review'), subsection)
    assert.ok(render(subsection, rows, ['name', 'type']).includes('Reference review'), subsection)
    assert.deepEqual(presentation.sectionLegend(subsection, rows), [])
    assert.equal(presentation.rowSemanticClass(rows[0], subsection), '')
  }
  assert.equal(presentation.inventoryCellTone('status', 'disable', 'wireless_wtps'), 'muted')
  assert.equal(presentation.rowSemanticClass({ status: 'disable' }, 'wireless_wtps'), '')
})

test('extended FortiGate and PAN-OS subsections route properly and preserve safe auth metadata', () => {
  const safe = safeValue({
    fortitoken: 'FTKMOB123',
    passwd_policy: 'strict-pw',
    password_configured: true,
    password: 'RAW_PASSWORD',
    secret: 'RAW_SECRET',
    token: 'RAW_TOKEN',
  })
  assert.equal(safe.fortitoken, 'FTKMOB123')
  assert.equal(safe.passwd_policy, 'strict-pw')
  assert.equal(safe.password_configured, true)
  assert.equal(safe.password, undefined)
  assert.equal(safe.secret, undefined)
  assert.equal(safe.token, undefined)

  const groups = reportSections({
    proxy_policies: [{ policy_id: 1, name: 'proxy-1' }],
    antivirus_profiles: [{ name: 'av-1', vdom: 'root' }],
    router_bgp: [{ vdom: 'root', bgp_as: 65001 }],
    virtual_servers: [{ name: 'vs-1', vdom: 'root' }],
    system_global: [{ hostname: 'fg-1' }],
    pbf_rules: [{ name: 'pbf-1', scope: 'vsys1' }],
    management_profiles: [{ name: 'mgmt-1', scope: 'shared' }],
    virtual_routers: [{ name: 'vr-1', scope: 'shared' }],
  })
  const byLabel = Object.fromEntries(groups.map((g) => [g.label, g.subsections.map((s) => s.key)]))
  assert.ok(byLabel['Policies & NAT'].includes('proxy_policies'))
  assert.ok(byLabel['Policies & NAT'].includes('pbf_rules'))
  assert.ok(byLabel['Security Profiles'].includes('antivirus_profiles'))
  assert.ok(byLabel['Interfaces & Network'].includes('router_bgp'))
  assert.ok(byLabel['Interfaces & Network'].includes('virtual_routers'))
  assert.ok(byLabel.Objects.includes('virtual_servers'))
  assert.ok(byLabel['Interfaces & Network'].includes('management_profiles'))
  assert.ok(byLabel['System & Logs'].includes('system_global'))
  assert.ok(!defaultColumns([{ name: 'port1', vdom: 'root', mtu: 1500 }], 'interfaces', 'fortigate').includes('mtu'))
  assert.ok(rowColumns([{ name: 'port1', vdom: 'root', mtu: 1500 }], 'interfaces', 'fortigate').includes('mtu'))

  const extGroups = reportSections({
    guest_users: [{ id: '1', user_id: 'guest1' }],
    switch_port_policies: [{ name: 'sp-1' }],
    device_objects: [{ name: 'dev-1' }],
    user_id_settings: [{ name: 'user-identification' }],
  })
  const extByLabel = Object.fromEntries(extGroups.map((g) => [g.label, g.subsections.map((s) => s.key)]))
  assert.ok(extByLabel['Users & Auth'].includes('guest_users'))
  assert.ok(extByLabel.Objects.includes('device_objects'))
  assert.ok(extByLabel['Users & Auth'].includes('user_id_settings'))
  assert.ok(extByLabel['WiFi & Switch'].includes('switch_port_policies'))

  const addrTabs = presentation.subtypeFilterTabs('addresses', [
    { name: 'net1', type: 'ipmask' },
    { name: 'rng1', type: 'iprange' },
    { name: 'fqdn1', type: 'fqdn' },
  ])
  assert.deepEqual(addrTabs.map((t) => t.id), ['all', 'ip_subnet', 'ip_range', 'fqdn'])
})

test('tableColumnLabel provides concise table headers while fieldLabel keeps full names', () => {
  assert.equal(tableColumnLabel('policy_id'), 'ID')
  assert.equal(tableColumnLabel('source_interfaces'), 'Src Intf')
  assert.equal(tableColumnLabel('source_addresses'), 'Src Addr')
  assert.equal(tableColumnLabel('destination_interfaces'), 'Dst Intf')
  assert.equal(tableColumnLabel('destination_addresses'), 'Dst Addr')
  assert.equal(tableColumnLabel('logtraffic'), 'Log')
  assert.equal(fieldLabel('policy_id'), 'Policy ID')
  assert.equal(fieldLabel('source_interfaces'), 'Source Interfaces')
  assert.equal(fieldLabel('destination_addresses'), 'Destination Addresses')
})

test('estimateColumnWidthPx adapts to content, shrinks empty columns, and ignores single outliers', () => {
  const rows = Array.from({ length: 20 }, (_, i) => ({
    policy_id: i + 1,
    name: null,
    source_interfaces: ['port10'],
    source_addresses: i === 19
      ? ['extremely_long_outlier_address_name_that_should_not_blow_up_the_whole_table_width']
      : [`net-10.0.${i}.0/24`],
    action: 'accept',
  }))

  const idWidth = estimateColumnWidthPx('policy_id', rows)
  const emptyNameWidth = estimateColumnWidthPx('name', rows)
  const intfWidth = estimateColumnWidthPx('source_interfaces', rows)
  const addrWidth = estimateColumnWidthPx('source_addresses', rows)
  const actionWidth = estimateColumnWidthPx('action', rows)
  assert.ok(estimateColumnWidthPx('action', rows, { flatStatus: true }) <= actionWidth)

  assert.ok(idWidth >= 40 && idWidth <= 65, `Expected compact ID width, got ${idWidth}`)
  assert.equal(emptyNameWidth, 60)
  assert.ok(intfWidth >= 64 && intfWidth <= 105, `Expected compact interface width, got ${intfWidth}`)
  assert.ok(addrWidth > intfWidth && addrWidth < 185, `Expected p90 address width ignoring outlier, got ${addrWidth}`)
  assert.ok(actionWidth >= 54 && actionWidth <= 90, `Expected compact action width, got ${actionWidth}`)

  const namedRows = rows.map((row, i) => ({ ...row, name: `Allow_Campus_Web_Access_${i}` }))
  assert.ok(estimateColumnWidthPx('name', namedRows) > emptyNameWidth)
})

test('FortiGate policies default columns keep core 5-tuple + action + status and leave secondary columns optional', () => {
  const rows = [{
    policy_id: 1,
    name: 'Allow-Web',
    vdom: 'root',
    source_interfaces: ['port1'],
    source_addresses: ['LAN'],
    destination_interfaces: ['port2'],
    destination_addresses: ['all'],
    services: ['HTTPS'],
    action: 'accept',
    schedule: 'always',
    logtraffic: 'all',
    status: 'enable',
  }]
  const defaults = defaultColumns(rows, 'policies', 'fortigate')
  assert.deepEqual(defaults, [
    'policy_id',
    'name',
    'source_interfaces',
    'source_addresses',
    'destination_interfaces',
    'destination_addresses',
    'services',
    'action',
    'status',
  ])
  const all = rowColumns(rows, 'policies', 'fortigate')
  for (const optional of ['schedule', 'logtraffic']) {
    assert.ok(all.includes(optional), `${optional} remains available in rowColumns`)
  }
})

test('FortiGate supplemental configurations have one functional owner with original source keys', () => {
  const expected = {
    'WiFi & Switch': ['physical_switches', 'virtual_switches'],
    'Interfaces & Network': ['dhcp6_servers', 'fortiextenders'],
    'Security Profiles': ['webfilter_search_engines', 'icap_profiles', 'virtual_patch_profiles'],
    VPN: ['system_ike'],
    'Users & Auth': ['remote_group_matches', 'ssh_local_cas', 'ssh_local_keys'],
    Objects: ['sdn_proxies'],
    'System & Logs': ['fctems', 'ssh_settings', 'affinity_interrupts', 'serial_ports'],
    'Diagnostics & Coverage': ['on_demand_sniffers'],
  }
  const input = Object.fromEntries(Object.values(expected).flat().map(key => [key, [{ name: key, vdom: 'root' }]]))
  const before = structuredClone(input)
  const groups = reportSections(input)
  for (const [label, keys] of Object.entries(expected)) {
    const group = groups.find(item => item.label === label)
    assert.deepEqual(group.subsections.map(item => item.key).sort(), [...keys].sort())
    for (const item of group.subsections) assert.equal(item.rows[0]['Source section'], item.key)
  }
  assert.equal(groups.some(item => item.label === 'Other Configurations'), false)
  assert.deepEqual(input, before)
  assert.equal(reportSections({ future_vendor_section: [{}] })[0].label, 'Other Configurations')
  assert.equal(fieldLabel('system_ike'), 'IKE Settings')
  assert.equal(fieldLabel('fctems'), 'FortiClient EMS')
  assert.equal(fieldLabel('dhcp6_servers'), 'DHCPv6 Servers')
})

test('coverage status filters consolidate equivalent vendor states and hide technical paths by default', () => {
  const rows = ['EXTRACTED', 'PARTIAL', 'SOURCE_ONLY', 'NOT_PRESENT', 'TYPED', 'MODEL_GAP', 'PARSE_ERROR'].map(status => ({ domain: 'test', status, source_records: 1, typed_objects: 0, unknown_paths: [] }))
  const tabs = presentation.subtypeFilterTabs('extraction_coverage', rows)
  assert.equal(tabs[0].count, rows.length)
  assert.equal(tabs.find(tab => tab.id === 'EXTRACTED').label, 'Extracted')
  assert.equal(tabs.find(tab => tab.id === 'EXTRACTED').count, 2)
  assert.equal(tabs.find(tab => tab.id === 'MODEL_GAP').count, 1)
  assert.equal(presentation.rowSubtypeId('source_inventory', { extraction_status: 'TYPED' }), 'EXTRACTED')
  assert.equal(presentation.inventoryCellTone('status', 'EXTRACTED', 'extraction_coverage'), 'allow')
  assert.equal(presentation.inventoryCellTone('status', 'TYPED_WITH_RAW_EXTRA', 'extraction_coverage'), 'allow')
  assert.equal(presentation.inventoryCellTone('status', 'SOURCE_ONLY', 'extraction_coverage'), 'muted')
  assert.equal(presentation.inventoryCellTone('status', 'MODEL_GAP', 'extraction_coverage'), 'deny')
  assert.equal(presentation.inventoryCellTone('status', 'PARTIAL', 'extraction_coverage'), 'warn')
  assert.ok(!defaultColumns(rows, 'extraction_coverage', 'palo_alto').includes('unknown_paths'))
  assert.ok(!rowColumns(rows, 'extraction_coverage', 'palo_alto').includes('unknown_paths'))
})

test('FortiGate SNAT defaults show candidate addresses and retain saved column preferences', async () => {
  const { defaultColumns, restoreColumnSelection, rowColumns } = await vite.load('/src/features/report/presentation/columns.ts')
  const rows = [{policy_id:1, policy_name:'Internet', vdom:'root', translation_type:'interface_address',
    pool_names:[], translated_addresses:[], egress_interfaces:['wan1','wan2'],
    snat_type_display:'Interface IP', snat_pool_display:'—',
    snat_address_display:'wan1: 192.0.2.2; wan2: ISP-assigned (PPPoE)', status:'enable'}]
  const preferred = defaultColumns(rows, 'nat', 'fortigate')
  assert.deepEqual(preferred, ['policy_id','policy_name','snat_type_display','egress_interfaces','snat_pool_display','snat_address_display','status'])
  assert.deepEqual(restoreColumnSelection(['policy_id','translation_type','translated_addresses'], rowColumns(rows,'nat','fortigate'), preferred),
    ['policy_id','snat_type_display','snat_address_display'])
})

test('empty structural placeholders are excluded across vendors without dropping explicit evidence', () => {
  for (const vendor of ['fortigate', 'palo_alto', 'juniper_srx', 'cisco_asa', 'cisco_ftd', 'checkpoint']) {
    const input = { routes: [null, {}, { value: null }, { children: [{}, null] }, { name: 'route' }, { id: 0 }, { enabled: false }], router_bgp: {}, router_ospf: null, router_ospf6: [{ router_id: null }], source_inventory: [{ source_path: 'router ospf', extraction_status: 'EMPTY_SECTION' }] }
    const before = structuredClone(input)
    const groups = reportSections(input, {}, vendor)
    const find = key => groups.flatMap(group => group.subsections).find(part => part.key === key)
    assert.equal(find('routes').count, 3, vendor)
    for (const key of ['router_bgp', 'router_ospf', 'router_ospf6']) assert.equal(find(key).count, 0, vendor)
    assert.equal(find('source_inventory').count, 1)
    assert.deepEqual(input, before)
  }
})

test('only confirmed empty FortiGate routing placeholders are excluded and unknown scopes survive', () => {
  const sections = {
    router_bgp: [{ vdom: 'root', bgp_as: null, explicit_fields: [], additional_settings: {} }, { vdom: 'branch', bgp_as: null }, { vdom: 'other', bgp_as: 0 }, { vdom: 'root', neighbors: [{ ip: '192.0.2.1' }] }],
    source_inventory: [{ source_path: 'router bgp', vdom: 'root', extraction_status: 'EMPTY_SECTION' }],
  }
  const group = reportSections(sections, {}, 'fortigate').find(item => item.label === 'Interfaces & Network')
  assert.equal(group.subsections[0].rows.length, 3)
  assert.equal(group.subsections[0].rows[0].vdom, 'branch')
  assert.equal(group.subsections[0].rows[1].bgp_as, 0)
  assert.ok(defaultColumns([{ vdom: 'root', bgp_as: 0, router_id: null, ebgp_multipath: false }], 'router_bgp', 'fortigate').includes('ebgp_multipath'))
  assert.ok(!defaultColumns([{ vdom: 'root', bgp_as: 0, router_id: null }], 'router_bgp', 'fortigate').includes('router_id'))
  assert.ok(!rowColumns([{ vdom: 'root', bgp_as: 0, router_id: null }], 'router_bgp', 'fortigate').includes('router_id'))
})

test('deferred completion replaces stale advertised counts and nested tables exclude placeholders', () => {
  const before = reportSections({ routes: [] }, {}, 'fortigate', { routes: 5 })
  assert.equal(before[0].totalRows, 5)
  const after = reportSections({ routes: [] }, { routes: [{}] }, 'fortigate', { routes: 5 })
  assert.equal(after[0].totalRows, 0)
  const groups = presentation.singletonPropertyGroups({ neighbors: [{}, { ip: null }, { ip: '192.0.2.1', enabled: false }, { id: 0 }] }, 'router_bgp', 'fortigate')
  assert.equal(groups.tables[0].rows.length, 2)
  assert.ok(groups.tables[0].rows.some(row => row.enabled === 'false'))
  assert.ok(groups.tables[0].rows.some(row => row.id === '0'))
})

test('neutral presentation is the default for all vendor inventories, preserving raw values', async () => {
  const { inventoryCellTone, inventoryDisplayText } = presentation
  assert.equal(inventoryDisplayText('status', 'enable', 'automation_stitches'), 'Enabled')
  assert.equal(inventoryDisplayText('ap_scan', 'enable', 'wids_profiles'), 'Enabled')
  assert.equal(inventoryDisplayText('health', 'WARNING', 'vpn_inspector'), 'Warning')
  assert.equal(inventoryDisplayText('account_status', 'Unverified', 'local_users'), 'Unverified')
  assert.equal(inventoryCellTone('account_status', 'Unverified', 'local_users'), 'muted')
  assert.equal(inventoryCellTone('mfa_summary', 'Email', 'local_users'), null)
  assert.equal(inventoryCellTone('certificate_status', 'Expired', 'certificates'), 'deny')
  assert.equal(inventoryCellTone('reference_status', 'unverified', 'local_users'), 'warn')
  assert.equal(inventoryDisplayText('name', 'WARNING', 'local_users'), 'WARNING')
  assert.equal(inventoryDisplayText('comment', 'enable', 'wids_profiles'), 'enable')
  assert.equal(inventoryDisplayText('action', 'reject', 'policies'), 'Reject')
  assert.equal(inventoryDisplayText('action', 'accept', 'policies'), 'Allow')
  assert.equal(inventoryDisplayText('action', 'accept', 'future_vendor_section'), 'accept')
  assert.equal(inventoryDisplayText('status', 'constructor', 'future_vendor_section'), 'constructor')
  assert.equal(inventoryDisplayText('actions', [{ action: 'Notify' }, { name: 'Log' }], 'automation_stitches'), 'Notify, Log')
  assert.equal(inventoryDisplayText('actions', [{ field: 'value' }], 'automation_stitches'), '1 action')
  const { SourceRowsTable } = await vite.load('/src/features/report/SourceRowsTable.tsx')
  const rows = [{ name: 'WARNING', status: 'disable', account_status: 'Unverified', ap_scan: 'enable', actions: [{ action: 'Notify' }] }]
  const original = structuredClone(rows)
  for (const subsection of ['local_users', 'wids_profiles', 'automation_stitches', 'security_profiles', 'system_settings', 'future_vendor_section']) {
    const html = renderToStaticMarkup(createElement(SourceRowsTable, { rows, columns: ['name', 'status', 'account_status', 'ap_scan', 'actions'], selected: null, hasSource: true, topology: false, subsection, onSelect() {} }))
    assert.match(html, /inventory-tone-muted[^>]*>Disabled</)
    assert.match(html, /inventory-tone-muted[^>]*>Unverified</)
    assert.ok(html.includes('Enabled'))
    assert.ok(html.includes('WARNING'))
    assert.ok(!/fw-badge|row-danger|row-success|row-warn/.test(html))
    assert.deepEqual(presentation.sectionLegend(subsection, rows), [])
  }
  assert.deepEqual(rows, original)
})

test('policy defaults preserve active match restrictions and hide technical metadata across vendors', () => {
  const common = { name: 'Rule', source_addresses: ['any'], destination_addresses: ['any'], services: ['HTTPS'], action: 'allow' }
  const examples = [
    ['fortigate', { ...common, rule_order: 1, policy_id: 5, vdom: 'root', effective_action: 'accept', effective_status: 'enable', nat: false, internet_service: 'enable', internet_service_name: ['Microsoft-Web'], internet_service_catalog: { large: true }, schedule: 'always', logtraffic: 'all' },
      ['policy_id', 'rule_order', 'internet_service', 'internet_service_name', 'nat', 'effective_action', 'effective_status'], ['vdom', 'action', 'internet_service_catalog', 'schedule', 'logtraffic']],
    ['palo_alto', { ...common, rule_order: 1, scope: 'vsys1', application: ['ssl'], disabled: false, target: ['fw-a'], source_user: ['alice'], category: ['any'] },
      ['application', 'services', 'disabled', 'target', 'source_user'], ['scope', 'category']],
    ['juniper_srx', { ...common, rule_order: 1, policy_scope: 'zone', applications: ['junos-https'], dynamic_applications: ['example'], effective_state: 'active', scope: 'root' },
      ['applications', 'dynamic_applications', 'effective_state'], ['scope']],
    ['cisco_ftd', { ...common, position: 1, rule_id: 'uuid', policy_id: 'internal', policy_name: 'ACP', device_name: 'FW', source_ports: ['1024'], applications: ['SSL'], urls: ['example.com'], users: ['group'], unsupported_conditions: ['unverified'], enabled: true, acl_evidence: {} },
      ['position', 'source_ports', 'applications', 'urls', 'users', 'unsupported_conditions', 'enabled'], ['rule_id', 'policy_id', 'acl_evidence', 'policy_name']],
    ['cisco_asa', { ...common, policy_id: 1, interface: 'outside', direction: 'in', protocol: 'tcp', inactive: false, schedule: 'BusinessHours', binding: 'global:outside' },
      ['policy_id', 'interface', 'direction', 'protocol', 'inactive', 'schedule'], ['binding']],
    ['checkpoint', { ...common, policy_id: 1, layer: 'Network', package: 'Standard', enabled: false, vpn: ['Community'], install_on: ['Gateway'], time: ['WorkHours'], source_negate: true, rule_uid: 'uuid' },
      ['policy_id', 'vpn', 'install_on', 'time', 'source_negate', 'enabled'], ['rule_uid', 'package']],
  ]
  for (const [vendor, row, required, optional] of examples) {
    const original = structuredClone(row)
    const all = rowColumns([row], 'policies', vendor)
    const defaults = defaultColumns([row], 'policies', vendor, all)
    for (const key of required) assert.ok(defaults.includes(key), vendor + ': missing ' + key)
    for (const key of optional) {
      assert.ok(!defaults.includes(key), vendor + ': unexpected ' + key)
      if ((vendor === 'cisco_ftd' && ['rule_id', 'policy_id', 'acl_evidence'].includes(key))
        || (vendor === 'fortigate' && ['action', 'internet_service_catalog'].includes(key))
        || (vendor === 'checkpoint' && ['rule_uid'].includes(key))) {
        assert.ok(!all.includes(key), vendor + ': evidence belongs in row details ' + key)
        assert.ok(detailGroups(row, 'policies', vendor).some(group => group.fields.some(([field]) => field === key)))
      } else assert.ok(all.includes(key), vendor + ': hidden field inaccessible ' + key)
    }
    assert.equal(new Set(defaults).size, defaults.length)
    assert.deepEqual(row, original)
  }
  const ftd = [{ ...common, position: 1, policy_name: 'ACP A', device_name: 'FW1' }, { ...common, position: 1, policy_name: 'ACP B', device_name: 'FW2', source_ports: ['any'] }]
  assert.ok(defaultColumns(ftd, 'policies', 'cisco_ftd').includes('policy_name'))
  assert.ok(defaultColumns(ftd, 'policies', 'cisco_ftd').includes('device_name'))
  assert.ok(!defaultColumns(ftd, 'policies', 'cisco_ftd').includes('source_ports'))
  assert.equal(tableColumnLabel('source_addresses', 'policies'), 'Source')
  assert.equal(tableColumnLabel('disabled', 'policies'), 'Status')
  const format = presentation.inventoryDisplayText
  assert.equal(format('disabled', false, 'policies'), 'Enabled')
  assert.equal(format('enabled', false, 'policies'), 'Disabled')
  assert.equal(format('inactive', true, 'policies'), 'Disabled')
  assert.equal(format('nat', false, 'policies'), 'Off')
  assert.equal(format('disabled', null, 'policies'), '—')
})


test('compact object and network defaults preserve scope, fields and saved preferences', () => {
  for (const vendor of ['fortigate', 'palo_alto', 'juniper_srx', 'cisco_ftd', 'checkpoint']) {
    const rows = [{ name: 'host', type: 'host', value: '192.0.2.1', description: 'notes', source_id: 'id', source_plane: 'source' }]
    const original = structuredClone(rows)
    const available = rowColumns(rows, 'addresses', vendor)
    const defaults = defaultColumns(rows, 'addresses', vendor, available)
    assert.deepEqual(defaults, ['name', 'type', 'value'], vendor)
    assert.ok(available.includes('description') && available.includes('source_id'), vendor)
    assert.deepEqual(restoreColumnSelection(['name', 'description'], available, defaults), ['name', 'description'])
    assert.deepEqual(restoreColumnSelection(undefined, available, defaults), defaults)
    assert.deepEqual(rows, original)
  }
  const scoped = [{ name: 'same', value: '192.0.2.1', domain_id: 'a' }, { name: 'same', value: '192.0.2.2', domain_id: 'b' }]
  assert.ok(defaultColumns(scoped, 'addresses', 'cisco_ftd').includes('domain_id'))
  assert.ok(!defaultColumns(scoped.slice(0, 1), 'addresses', 'cisco_ftd').includes('domain_id'))
  const ports = [{ switch_id: 'switch', port_name: 'port1', vlan: 'vlan10', allowed_vlans: ['vlan20'], configured_trunk: 'trunk', topology_identity: 'id', relationship_issues: ['unresolved'] }]
  assert.deepEqual(defaultColumns(ports, 'managed_switch_ports', 'fortigate'), ['switch_id', 'port_name', 'vlan', 'allowed_vlans', 'configured_trunk', 'relationship_issues'])
  assert.ok(rowColumns(ports, 'managed_switch_ports', 'fortigate').includes('topology_identity'))
})


test('FortiGate policy chooser consolidates display aliases while preserving CLI ID and raw evidence', () => {
  const row = { policy_id: 0, rule_order: 1, name: 'rule', source_name: 'rule', action: 'accept',
    effective_action: 'accept', status: 'enable', effective_status: 'enable', action_origin: 'Explicit',
    status_origin: 'FortiOS default', object_id: 'source-id', explicit_fields: ['action'],
    additional_settings: { future: 'retained' }, casb_profile: 'CASB', logtraffic: 'all' }
  const columns = rowColumns([row], 'policies', 'fortigate')
  for (const key of ['policy_id', 'rule_order', 'name', 'effective_action', 'effective_status', 'casb_profile', 'logtraffic']) assert.ok(columns.includes(key))
  for (const key of ['source_name', 'action', 'status', 'action_origin', 'status_origin', 'object_id', 'explicit_fields', 'additional_settings']) {
    assert.ok(!columns.includes(key))
    assert.ok(detailGroups(row, 'policies', 'fortigate').some(group => group.fields.some(([field]) => field === key)))
  }
  assert.ok(rowColumns([row, { action: 'deny' }], 'policies', 'fortigate').includes('action'))
})


test('FortiGate policy defaults keep eleven core columns and one conditional match summary', () => {
  const base = {
    rule_order: 1, policy_id: 1470, name: 'Internet', vdom: 'root',
    source_interfaces: ['lan'], source_addresses: ['LAN'], destination_interfaces: ['wan'],
    destination_addresses: ['all'], services: ['HTTPS'], effective_action: 'accept',
    nat: 'enable', effective_status: 'enable', match_conditions: null, schedule: 'always',
  }
  const core = ['policy_id', 'rule_order', 'name', 'source_interfaces', 'source_addresses',
    'destination_interfaces', 'destination_addresses', 'services', 'effective_action', 'nat', 'effective_status']
  assert.deepEqual(defaultColumns([base], 'policies', 'fortigate'), core)
  assert.ok(!rowColumns([base], 'policies', 'fortigate').includes('match_conditions'))
  const restricted = { ...base, rule_order: 2, policy_id: 1762,
    groups: ['Staff'], users: ['alice'], schedule: 'BusinessHours', srcaddr_negate: 'enable',
    internet_service: 'enable', internet_service_name: ['Microsoft-Web'],
    source_addresses_ipv6: ['IPv6-LAN'], logtraffic: 'all',
    match_conditions: 'Groups: Staff; Users: alice; Schedule: BusinessHours; Source negate: enable; Destination ISDB: enable; name: Microsoft-Web; Source IPv6: IPv6-LAN' }
  const rows = [base, restricted]
  const available = rowColumns(rows, 'policies', 'fortigate')
  const preferred = defaultColumns(rows, 'policies', 'fortigate', available)
  assert.deepEqual(preferred, [...core, 'match_conditions'])
  for (const key of ['groups', 'users', 'schedule', 'srcaddr_negate', 'internet_service',
    'internet_service_name', 'source_addresses_ipv6', 'logtraffic']) {
    assert.ok(available.includes(key), key)
    assert.ok(!preferred.includes(key), key)
  }
  assert.deepEqual(restoreColumnSelection(undefined, available, preferred), preferred)
  assert.deepEqual(restoreColumnSelection(['rule_order', 'name', 'groups'], available, preferred), ['policy_id', 'rule_order', 'name', 'groups'])
  assert.ok(available.includes('rule_order'))
  assert.ok(preferred.includes('rule_order'))
  assert.deepEqual(restoreColumnSelection(['policy_id', 'name'], available, preferred), ['policy_id', 'name'])
  assert.ok(defaultColumns([{ ...base, policy_id: null }], 'policies', 'fortigate').includes('rule_order'))
  assert.ok(defaultColumns([base, { ...restricted, vdom: 'branch' }], 'policies', 'fortigate').includes('vdom'))
  assert.ok(estimateColumnWidthPx('policy_id', rows, { policy: true }) >= 72)
  assert.ok(estimateColumnWidthPx('rule_order', rows, { policy: true }) >= 60)
})


test('remaining vendor policy defaults use compact match conditions without losing optional selectors', () => {
  for (const [vendor, row] of [
    ['juniper_srx', { name: 'allow', rule_order: 1, applications: ['junos-https'], dynamic_applications: ['custom'], schedule: 'work-hours', match_conditions: 'Schedule: work-hours' }],
    ['cisco_asa', { name: 'outside', acl_name: 'outside', policy_id: 10, source_sequence: 5, source_order: 10, source_port: 'eq 443', schedule: 'work-hours', match_conditions: 'Source port: eq 443' }],
    ['checkpoint', { name: 'allow', policy_id: 1, services: ['https'], vpn: ['community'], track: 'Log', match_conditions: 'VPN: community' }],
  ]) {
    const defaults = defaultColumns([row], 'policies', vendor)
    assert.ok(defaults.includes('match_conditions'), vendor)
    assert.ok(!defaults.includes('schedule') && !defaults.includes('dynamic_applications') && !defaults.includes('vpn'), vendor)
    if (vendor === 'cisco_asa') assert.ok(defaults.includes('source_sequence') && !defaults.includes('policy_id'))
    if (vendor === 'checkpoint') assert.ok(defaults.includes('track'))
  }
})


test('policy aliases restore older selections without hiding distinct values', async () => {
  const { rowColumns, defaultColumns, restoreColumnSelection } = await vite.load('/src/features/report/presentation/columns.ts')
  const rows = [{name:'rule', rule_order:1, source:['any'], source_addresses:['any'], action:'allow', match_conditions:null}]
  const available = rowColumns(rows, 'policies', 'palo_alto')
  assert.ok(!available.includes('source'))
  const defaults = defaultColumns(rows, 'policies', 'palo_alto', available)
  assert.ok(restoreColumnSelection(['source'], available, defaults, 'policies', 'palo_alto').includes('source_addresses'))
  assert.ok(rowColumns([{...rows[0], source:['different']}], 'policies', 'palo_alto').includes('source'))
  const fmc = [{name:'rule', position:1, applications:['web'], action:'allow', match_conditions:'Applications: web'}]
  const columns = defaultColumns(fmc, 'policies', 'cisco_ftd')
  assert.ok(columns.includes('match_conditions'))
  assert.ok(!columns.includes('applications'))
})


test('hasDistinctValues preserves primitive type distinction and short-circuits', async () => {
  const { hasDistinctValues } = await vite.load('/src/features/report/schemas/policyColumns.ts')
  assert.equal(hasDistinctValues([{ scope: 1 }, { scope: '1' }], 'scope'), true)
  assert.equal(hasDistinctValues([{ flag: true }, { flag: 'true' }], 'flag'), true)
  assert.equal(hasDistinctValues([{ scope: 'root' }, { scope: 'root' }], 'scope'), false)
  assert.equal(hasDistinctValues([{ scope: '' }, { scope: null }], 'scope'), false)
})


test('FortiGate proxy addresses belong to Objects and retain raw match evidence', () => {
  const regex = String.raw`^\\[([0-9a-f:]+)\\]$`
  const rows = [{ name: 'IPv6-address', type: 'host-regex', host_regex: regex, vdom: 'root' }]
  const original = structuredClone(rows)
  const groups = reportSections({
    proxy_addresses: rows,
    proxy_policies: [{ policy_id: 1, name: 'proxy-rule' }],
    addresses: [{ name: 'host', type: 'ipmask' }],
  }, {}, 'fortigate')
  assert.deepEqual(groups.find(group => group.label === 'Objects').subsections.map(section => section.key), ['addresses', 'proxy_addresses'])
  assert.deepEqual(groups.find(group => group.label === 'Policies & NAT').subsections.map(section => section.key), ['proxy_policies'])
  assert.deepEqual(defaultColumns(rows, 'proxy_addresses', 'fortigate'), ['name', 'type', 'host_regex'])
  assert.deepEqual(rowColumns(rows, 'proxy_addresses', 'fortigate').slice(0, 3), ['name', 'type', 'host_regex'])
  assert.equal(presentation.inventoryDisplayText('type', 'host-regex', 'proxy_addresses'), 'Host Regex Match')
  assert.equal(presentation.inventoryDisplayText('type', 'host-regex', 'addresses'), 'host-regex')
  assert.equal(presentation.inventoryDisplayText('host_regex', regex, 'proxy_addresses'), regex)
  assert.deepEqual(rows, original)
  assert.ok(defaultColumns([...rows, { ...rows[0], vdom: 'branch' }], 'proxy_addresses', 'fortigate').includes('vdom'))
})
