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

test('configuration summary renders 8 tiles once, preserves missing and zero values, and keeps informational rows plain', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const render = (data) => renderToStaticMarkup(createElement(SourceReport, {
    data, excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  const data = { vendor: 'fortigate', summary: { objects: { policies: 1724, interfaces: 83, addresses: 6000, address_groups: 100, services: 100, service_groups: 56 }, unsupported_count: 2 }, sections: { schedules: [], nat: [{ name: 'nat1' }, { name: 'nat2' }], routes: [{ id: 1 }], vpn_tunnels: [{ name: 'vpn1' }], unresolved_references: [] } }
  const beforeData = structuredClone(data)
  const html = render(data)
  const strip = html.match(/<div class="[^"]*fw-summary-strip[^"]*"[\s\S]*?<\/section>/)[0]
  const tiles = [...strip.matchAll(/<(button|div)[^>]*class="[^"]*fw-summary-tile[^"]*"[^>]*>([\s\S]*?)<\/\1>/g)]
  const labels = ['Policies', 'Objects', 'Interfaces', 'Schedules', 'NAT', 'Routes', 'VPN', 'Unresolved Refs']
  const values = [1724, 6256, 83, 0, 2, 1, 1, 0]
  assert.equal(tiles.length, labels.length)
  tiles.forEach((tile, index) => {
    assert.ok(tile[2].includes(`>${labels[index]}<`))
    assert.ok(tile[2].includes(`>${values[index].toLocaleString()}<`))
    assert.equal(tile[1], 'button')
    assert.ok(tile[2].includes('›'))
  })
  assert.ok(html.includes('Unsupported / source-only: 2'))
  assert.ok(!html.includes('About these counts'))
  assert.ok(!strip.includes('Review findings'))
  assert.ok(!strip.includes('is-warning'))
  const missing = render({ vendor: 'fortigate' })
  const missingStrip = missing.match(/<div class="[^"]*fw-summary-strip[^"]*"[\s\S]*?<\/section>/)[0]
  assert.equal((missingStrip.match(/>—</g) ?? []).length, 8)
  assert.match(render({ vendor: 'fortigate', sections: { unresolved_references: [{ reference: 'missing' }] } }), /fw-summary-tile is-warning/)
  assert.deepEqual(data, beforeData)
  const { SourceOverview } = await vite.load('/src/features/source/SourceOverview.tsx')
  for (const count of [0, 1, 2]) {
    const sections = { validation: ['error', 'warning'].flatMap((severity) => Array.from({ length: count }, (_, index) => ({ severity, message: `${severity}-${index}` }))) }
    const label = `${count} ${count === 1 ? 'error' : 'errors'} · ${count} ${count === 1 ? 'warning' : 'warnings'}`
    const rendered = render({ vendor: 'fortigate', sections })
    assert.ok(!rendered.includes('report-validation-attention'))
    if (count > 0) {
      assert.ok(rendered.includes('Config warnings / errors'))
    }
    const overview = renderToStaticMarkup(createElement(SourceOverview, { vendor: 'fortigate', vendorName: 'FortiGate', file: null, preview: { sections } }))
    assert.ok(overview.includes(`${label}</span>`))
  }
  assert.ok(!missing.includes('report-validation-attention'))
})

test('summary buttons retain their section and subsection destinations', () => {
  const { hooks, resetCursor } = createHookHarness()
  const exports = loadSourceReport(hooks)
  const data = { sections: { policies: [{ policy_id: 1 }], addresses: [{ name: 'host' }], address_groups: [{ name: 'group' }], interfaces: [{ name: 'port1' }], schedules: [{ name: 'always' }], nat: [{ name: 'nat' }], routes: [{ id: 1 }], unresolved_references: [{ reference: 'missing' }] } }
  let activeSection = 'Overview'
  function render() {
    resetCursor()
    return nodes(exports.SourceReport({
      data,
      activeSection,
      onSectionChange(next) { activeSection = next },
      excelProfile: 'fast',
      onExcelProfileChange() { },
      exporting: false,
      exportStatus: '',
      onExport() { },
    }))
  }
  for (const [label, section, subsection] of [
    ['Policies', 'Policies & NAT', 'policies'], ['Objects', 'Objects', 'addresses'], ['Interfaces', 'Interfaces & Network', 'interfaces'],
    ['Schedules', 'Objects', 'schedules'], ['NAT', 'Policies & NAT', 'nat'], ['Routes', 'Interfaces & Network', 'routes'], ['VPN', 'VPN'], ['Unresolved Refs', 'Diagnostics & Coverage', 'unresolved_references'],
  ]) {
    const tree = render()
    tree.find((node) => node.type === 'button' && nodes(node).some((child) => child.props?.children === label)).props.onClick()
    assert.equal(activeSection, section)
    const next = render()
    assert.ok(next.some((node) => node.props.role === 'tabpanel' && node.props['aria-label'] === section))
    if (subsection) assert.ok(next.some((node) => node.props.id === `subsection-tab-${subsection}` && node.props['aria-selected']))
    activeSection = 'Overview'
  }
})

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

test('combined interface views retain separate rows and counts, including empty and missing inventory', () => {
  const sections = { interface_topology: [{ name: 'same', kind: 'physical', vdom: 'a' }, { name: 'vpn', kind: 'vpn', vdom: 'a' }], interfaces: [{ name: 'same', vdom: 'a', status: false }] }
  const before = structuredClone(sections)
  const [group] = reportSections(sections)
  assert.equal(group.label, 'Interfaces & Network')
  assert.equal(reportSectionRowCount(group), 1)
  assert.equal(group.subsections[1].rows.length, 2)
  assert.equal(activeSubsection(group.subsections, '').key, 'interfaces')
  assert.equal(activeSubsection(group.subsections, 'interface_topology').rows[1].kind, 'vpn')
  assert.equal(group.subsections[0].rows[0].status, false)
  assert.equal(reportSectionRowCount(reportSections({ interfaces: [], interface_topology: sections.interface_topology })[0]), 0)
  assert.equal(reportSectionRowCount(reportSections({ interface_topology: sections.interface_topology })[0]), null)
  assert.equal(reportSectionRowCount(undefined), null)
  assert.equal(reportSectionRowCount(reportSections({ 'Interface Topology': [], Interfaces: [] })[0]), 0)
  assert.equal(reportSectionRowCount(reportSections({ routes: [{}] })[0]), 0)
  assert.deepEqual(sections, before)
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

test('interface topology rows retain topology relationships and enrich only unique scope-aware matches', () => {
  const inventory = [
    { name: 'port1', vdom: 'root', ip: '192.0.2.1/24', kind: null, status: false, 'Source section': 'interfaces' },
    { name: 'same', vdom: 'branch' },
    { name: 'ambiguous', status: true },
  ]
  const topology = [
    { name: 'port1', vdom: 'root', kind: 'physical', parent: null, physical_interfaces: ['port1'], path: ['port1'] },
    { name: 'port1', vdom: 'other', kind: 'physical' },
    { name: 'same', vdom: 'root', kind: 'aggregate' },
    { name: 'same', vdom: 'branch', kind: 'physical' },
    { name: 'ambiguous', vdom: 'one', kind: 'physical' },
    { name: 'ambiguous', vdom: 'two', kind: 'physical' },
    { name: 'topology-only', vdom: 'root', kind: 'vpn' },
  ]
  const before = structuredClone(inventory)
  const rows = interfaceTopologyRows(inventory, topology)
  assert.equal(rows.length, topology.length)
  assert.equal(rows[0].kind, null)
  assert.equal(rows[0].status, false)
  assert.equal(rows[0].ip, '192.0.2.1/24')
  assert.equal(rows[0].parent, null)
  assert.deepEqual(rows[0].physical_interfaces, ['port1'])
  assert.equal(rows[1].kind, 'physical')
  assert.equal(rows[3].kind, 'physical')
  assert.equal(rows[4].status, undefined)
  assert.equal(rows[6].name, 'topology-only')
  assert.deepEqual(inventory, before)
  assert.ok(rowColumns(rows, 'interface_topology').includes('physical_interfaces'))
  assert.ok(!defaultColumns(rows, 'interface_topology').includes('physical_interfaces'))
  assert.equal(fieldLabel('kind'), 'Interface type')
  assert.equal(fieldLabel('vlanid'), 'VLAN ID')
  assert.equal(fieldLabel('allowaccess'), 'Management access')
  assert.equal(fieldLabel('issues'), 'Topology issues')
  assert.equal(fieldLabel('physical_interfaces'), 'Underlying ports')
})

test('FortiGate topology keeps hierarchy while searching, sorting siblings, and collapsing parents', () => {
  const root = { name: 'agg1', vdom: 'root', kind: 'aggregate', topology_id: 'i0', topology_parent_id: null }
  const port1 = { name: 'port1', vdom: 'root', kind: 'physical', topology_id: 'i1', topology_parent_id: 'i0' }
  const vlan = { name: 'users.20', vdom: 'root', kind: 'vlan', topology_id: 'i2', topology_parent_id: 'i1' }
  const vpn = { name: 'vpn1', vdom: 'root', kind: 'vpn', topology_id: 'v0', topology_parent_id: 'i0' }
  const branchRoot = { name: 'a-agg', vdom: 'branch', kind: 'aggregate', topology_id: 'i3', topology_parent_id: null }
  const rows = [root, port1, vlan, vpn, branchRoot]
  const expanded = interfaceTopologyViewRows(rows, rows, { searching: false, collapsedIds: new Set() })
  assert.deepEqual(expanded, [branchRoot, root, port1, vlan, vpn])
  assert.deepEqual(interfaceTopologyViewRows(rows, rows, { searching: false, collapsedIds: new Set(['i0']) }), [branchRoot, root])
  assert.deepEqual(interfaceTopologyViewRows(rows, [vlan], { searching: true, collapsedIds: new Set(['i0']) }), [root, port1, vlan])
  assert.deepEqual(interfaceTopologyViewRows(rows, rows, { searching: false, collapsedIds: new Set(), sortKey: 'name', ascending: true }), [branchRoot, root, port1, vlan, vpn])
})

test('PAN-OS topology identities survive inventory merging and cycles cannot trap tree traversal', () => {
  const inventory = [{ name: 'ethernet1/3', scope: 'device:fw', source_identity: ['device:fw', '/network/interface/ethernet/entry', 'ethernet1/3', 1], description: 'WAN' }]
  const port = { name: 'ethernet1/3', scope: 'device:fw', source_identity: inventory[0].source_identity,
    object_family: 'interface', topology_id: 'if-port', topology_parent_id: 'if-ae', topology_child_count: 1,
    topology_depth: 1, topology_relation_type: 'aggregate-membership', topology_relationships: [{ relation_type: 'aggregate-membership' }] }
  const vpn = { name: 'ethernet1/3', scope: 'device:fw', object_family: 'ipsec-tunnel', topology_id: 'vpn-same-name',
    topology_parent_id: 'if-port', topology_depth: 2, topology_relationships: [{ relation_type: 'ipsec-tunnel-interface' }] }
  const merged = interfaceTopologyRows(inventory, [port, vpn])
  assert.equal(merged[0].description, 'WAN')
  assert.equal(merged[0].topology_id, 'if-port')
  assert.equal(merged[0].topology_parent_id, 'if-ae')
  assert.deepEqual(merged[0].topology_relationships, port.topology_relationships)
  assert.equal(merged[1].topology_id, 'vpn-same-name')
  assert.equal(merged[1].topology_parent_id, 'if-port')

  const ae = { name: 'ae1', topology_id: 'if-ae', topology_parent_id: 'if-port', topology_depth: 0 }
  const cycleRows = [ae, port, vpn]
  const ordered = interfaceTopologyViewRows(cycleRows, [vpn], { searching: true, collapsedIds: new Set() })
  assert.deepEqual(ordered.map((row) => row.topology_id), ['if-ae', 'if-port', 'vpn-same-name'])
})

test('PAN-OS topology relationship columns remain available to CSV and details', async () => {
  const row = { name: 'ethernet1/3.10', scope: 'device:fw', parent: 'ethernet1/3', aggregate: 'ae1',
    topology_id: 'if-unit', topology_parent_id: 'if-port', topology_child_count: 0, topology_depth: 2,
    topology_relation_type: 'structural-parent', topology_issues: ['Missing referenced item'],
    topology_relationships: [{ relation_type: 'structural-parent', status: 'RESOLVED', target_id: 'if-port' }] }
  const fields = detailGroups(row, 'interface_topology', 'palo_alto').flatMap((group) => group.fields)
  for (const key of ['topology_relation_type', 'topology_issues', 'topology_relationships']) assert.ok(fields.some(([field]) => field === key), key)
  assert.equal(defaultColumns([row], 'interface_topology', 'palo_alto').includes('topology_relationships'), false)
  assert.equal(fieldLabel('topology_parent_id'), 'Topology Parent Id')
})

test('FortiGate topology columns and address display keep source semantics', async () => {
  const rows = [
    { name: 'port1', alias: null, description: 'WAN uplink', vdom: 'branch', kind: 'physical', role: 'wan', vlanid: 0, vrf: 3,
      ip: '192.0.2.9 255.255.255.0', security_zone: 'outside', sdwan_zone: 'internet', status: 'down', topology_id: 'i0', topology_parent_id: null, topology_child_count: 2, topology_depth: 0 },
    { name: 'port1.1', vdom: 'branch', kind: 'physical', topology_id: 'i1', topology_parent_id: 'i0', topology_child_count: 1, topology_depth: 1 },
    { name: 'vlan20', vdom: 'branch', kind: 'vlan', topology_id: 'i2', topology_parent_id: 'i1', topology_child_count: 0, topology_depth: 2 },
    { name: 'port2', vdom: 'branch', kind: 'physical', topology_id: 'i3', topology_parent_id: 'i0', topology_child_count: 0, topology_depth: 1 },
  ]
  const columns = rowColumns(rows, 'interface_topology', 'fortigate')
  const defaults = defaultColumns(rows, 'interface_topology', 'fortigate')
  for (const key of ['name', 'alias', 'kind', 'ip', 'security_zone', 'vlanid', 'status']) assert.ok(defaults.includes(key))
  for (const key of ['description', 'sdwan_zone', 'vdom']) assert.equal(defaults.includes(key), false)
  assert.ok(columns.includes('role'))
  assert.ok(columns.includes('vrf'))
  assert.ok(!defaults.includes('role'))
  assert.ok(!defaults.includes('vrf'))
  const otherVendorDefaults = defaultColumns([{ name: 'ethernet1', scope: 'vsys1', kind: 'physical', role: 'layer3', ip: '192.0.2.1/24', zone: 'trust', vlanid: 10, virtual_routers: ['default'], vrf: 1, status: 'up', issues: [] }], 'interface_topology', 'other_vendor')
  assert.deepEqual(otherVendorDefaults, ['name', 'kind', 'ip', 'vlanid', 'zone', 'status'])
  assert.equal(tableColumnLabel('zone'), 'Security Zone')
  const sharedInterfaceRow = {
    name: 'ethernet1', alias: 'WAN', kind: 'physical', ip: '192.0.2.1/24', vlanid: 10,
    security_zone: 'outside', status: 'up', allowaccess: ['ping', 'https'], vdom: 'single',
  }
  for (const vendor of ['fortigate', 'palo_alto', 'juniper_srx', 'cisco_asa', 'cisco_ftd', 'checkpoint']) {
    assert.deepEqual(
      defaultColumns([sharedInterfaceRow], 'interface_topology', vendor),
      ['name', 'alias', 'kind', 'ip', 'vlanid', 'security_zone', 'status', 'allowaccess'],
      vendor,
    )
  }
  const panosTagDefaults = defaultColumns([
    { name: 'ethernet1/3.10', kind: 'layer3', ip: '192.0.2.1/24', tag: 10, zone: 'trust', status: 'up' },
  ], 'interface_topology', 'palo_alto')
  assert.deepEqual(panosTagDefaults, ['name', 'kind', 'ip', 'tag', 'zone', 'status'])
  assert.equal(tableColumnLabel('tag'), 'VLAN ID')
  const multiVdomDefaults = defaultColumns([
    { name: 'ethernet1', vdom: 'root', kind: 'physical' },
    { name: 'ethernet2', vdom: 'branch', kind: 'physical' },
  ], 'interface_topology', 'cisco_ftd')
  assert.ok(multiVdomDefaults.includes('vdom'))
  const singleNonRootDefaults = defaultColumns([{ name: 'ethernet1', vdom: 'branch', kind: 'physical' }], 'interface_topology', 'cisco_ftd')
  assert.equal(singleNonRootDefaults.includes('vdom'), false)
  assert.equal(presentation.interfaceAddressDisplay(rows[0].ip), '192.0.2.9/24')
  assert.equal(presentation.interfaceAddressDisplay('192.0.2.9/24'), '192.0.2.9/24')
  assert.equal(presentation.interfaceAddressDisplay('192.0.2.1'), '192.0.2.1')
  assert.equal(presentation.interfaceAddressDisplay('192.0.2.1 255.0.255.0'), '192.0.2.1 255.0.255.0')
  assert.equal(presentation.interfaceAddressDisplay('999.0.2.1 255.255.255.0'), '999.0.2.1 255.255.255.0')
  assert.equal(presentation.rowSemanticClass({ status: 'down', kind: 'physical' }, 'interface_topology'), '')
  assert.equal(presentation.rowSemanticClass({ status: 'disabled', issues: ['review'], kind: 'physical' }, 'interface_topology'), 'row-interface-issue')
  const { SourceRowsTable } = await vite.load('/src/features/report/SourceRowsTable.tsx')
  const html = renderToStaticMarkup(createElement(SourceRowsTable, {
    rows, columns: ['name', 'alias', 'ip'], selected: null, hasSource: true, topology: true,
    collapsedTopologyIds: new Set(), onToggleTopology() { }, onSelect() { },
  }))
  assert.ok(html.includes('WAN uplink'))
  assert.ok(html.includes('192.0.2.9/24'))
  assert.ok(html.includes('class="topology-connector"'))
  assert.ok(html.includes('M8 0 V50'))
  assert.ok(html.includes('M8 50 H24'))
  assert.ok(html.includes('M8 0 V100'))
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

test('configured counts exclude overlapping categories and expanded rows; explicit zero stays zero', () => {
  const data = { summary: { objects: { policies: 1724, interfaces: 83, addresses: 6000, address_groups: 100, services: 100, service_groups: 56, expanded_services: 1000, all_objects: 9000 }, validation: { severity_counts: { error: 0, warning: 0 } } }, sections: { services: Array.from({ length: 400 }, () => ({})), validation: [{ severity: 'error' }, { severity: 'warning' }] } }
  assert.deepEqual(reportCounts(data), { policies: 1724, interfaces: 83, objects: 6256, errors: 0, warnings: 0 })
  assert.equal(reportCounts({ summary: { objects: { addresses: 0, address_groups: 0, services: 0, service_groups: 0 } } }).objects, 0)
  assert.equal(reportCounts({}).objects, null)
  assert.equal(reportCounts({ sections: { validation: [{ severity: 'error' }, { severity: 'warning' }, { severity: 'info' }] } }).warnings, 1)
})

test('columns use the whole subsection and cells preserve empty, false, unknown, and safe presence metadata', () => {
  const rows = [{ name: 'one', password: 'synthetic-secret', members: [] }, { name: 'two', late_field: false, password_configured: true }]
  assert.deepEqual(rowColumns(rows), ['name', 'members', 'late_field', 'password_configured'])
  assert.equal(compactValue([]), '(empty list)')
  assert.equal(compactValue(''), '(empty string)')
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
  assert.equal(cellSummary(['HTTPS', 'DNS', 'SSH', 'PING']), 'HTTPS, DNS +2 more')
  for (const value of [false, 0, '', []]) assert.equal(cellSummary(value), compactValue(value))
  assert.equal(cellSummary(null), '—')
  assert.equal(cellSummary(undefined), '—')
  assert.notEqual(compactValue(null), compactValue(undefined))
  assert.equal(cellSummary([{ name: 'safe', token: 'synthetic-secret' }]), '1 fields')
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
    'name', 'scope', 'type', 'address_family', 'ipv4_value', 'ipv6_value', 'value',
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

test('FortiGate cli_vdom and cli_scope are omitted from interface table columns but retained in Details and source_inventory', () => {
  const row = { name: 'port1', vdom: 'corp', cli_vdom: null, cli_scope: 'global', ip: '192.0.2.1/24' }
  for (const subsection of ['interface_topology', 'interfaces']) {
    const columns = rowColumns([row], subsection, 'fortigate')
    assert.equal(columns.includes('cli_vdom'), false)
    assert.equal(columns.includes('cli_scope'), false)
    const detailFields = detailGroups(row, subsection, 'fortigate').flatMap((group) => group.fields)
    assert.equal(detailFields.find(([key]) => key === 'cli_scope')?.[1], 'global')
    assert.equal(detailFields.find(([key]) => key === 'cli_vdom')?.[1], null)
  }
  const inventoryColumns = rowColumns([{ source_path: 'system interface', name: 'port1', vdom: 'corp', cli_scope: 'global' }], 'source_inventory', 'fortigate')
  assert.equal(inventoryColumns.includes('cli_scope'), true)
})

test('FortiGate topology defaults show management access and omit relationship detail columns', () => {
  const row = {
    name: 'port1', kind: 'physical', ip: '192.0.2.1/24', allowaccess: ['ping', 'https'],
    parent: null, hierarchy_parent: null, relationship_type: null, aggregate: null,
    members: [], physical_interfaces: [], topology_path: ['port1'], topology_id: 'interface:0',
  }
  const columns = defaultColumns([row], 'interface_topology', 'fortigate')
  assert.ok(columns.includes('allowaccess'))
  for (const key of ['parent', 'members', 'aggregate']) assert.equal(columns.includes(key), false)
})

test('restored table columns discard removed fields, keep the identity column, and fall back when none remain', () => {
  const available = ['name', 'ip', 'allowaccess']
  const preferred = ['name', 'ip']
  assert.deepEqual(restoreColumnSelection(['name', 'allowaccess', 'removed_field'], available, preferred), ['name', 'allowaccess'])
  assert.deepEqual(restoreColumnSelection(['removed_field'], available, preferred), preferred)
})

test('semantic text, interface accents and monospace column helpers classify firewall objects accurately', () => {
  assert.equal(presentation.inventoryCellTone('action', 'accept', 'policies'), 'allow')
  assert.equal(presentation.inventoryCellTone('action', 'deny', 'policies'), 'deny')
  assert.equal(presentation.inventoryCellTone('status', 'enable'), null)
  assert.equal(presentation.inventoryCellTone('status', 'disable'), 'muted')
  assert.equal(presentation.inventoryCellTone('disabled', 'yes'), 'muted')
  assert.equal(presentation.inventoryCellTone('disabled', 'no'), null)
  assert.equal(presentation.inventoryCellTone('kind', 'vlan'), null)
  assert.equal(presentation.inventoryCellTone('kind', 'aggregate'), null)
  assert.equal(presentation.inventoryCellTone('kind', 'zone'), null)
  assert.equal(presentation.isMonoColumn('ip'), true)
  assert.equal(presentation.isMonoColumn('destination'), true)
  assert.equal(presentation.isMonoColumn('comments'), false)

  assert.equal(presentation.rowSemanticClass({ status: 'disable', kind: 'physical' }, 'interfaces'), '')
  assert.equal(presentation.rowSemanticClass({ status: 'enable', kind: 'zone' }, 'interfaces'), '')
  assert.equal(presentation.rowSemanticClass({ status: 'enable', kind: 'aggregate' }, 'interfaces'), 'row-interface-aggregate')
  assert.equal(presentation.rowSemanticClass({ status: 'enable', kind: 'vlan', vlanid: 10 }, 'interfaces'), 'row-interface-vlan')
  assert.equal(presentation.rowSemanticClass({ action: 'accept' }, 'policies'), '')
  assert.equal(presentation.rowSemanticClass({ action: 'deny' }, 'policies'), '')

  assert.deepEqual(presentation.sectionLegend('interfaces', [{ name: 'port1' }]), [])
  const policyLegend = presentation.sectionLegend('policies', [{ name: 'rule1' }])
  assert.deepEqual(policyLegend, [])
})

test('interface inventory uses three accents, actual legend categories, and no ordinary cell badges', async () => {
  const cases = [
    [{ name: 'port1', kind: 'physical', status: 'disable' }, ''],
    [{ name: 'zone1', kind: 'zone' }, ''],
    [{ name: 'vpn1', kind: 'tunnel', tag: 10 }, ''],
    [{ name: 'lo0', kind: 'loopback' }, ''],
    [{ name: 'bond0', kind: 'bonding' }, 'row-interface-aggregate'],
    [{ name: 'switch1', kind: 'hard-switch' }, 'row-interface-aggregate'],
    [{ name: 'ae1', kind: 'aggregate', status: 'disabled' }, 'row-interface-aggregate'],
    [{ name: 'ethernet1/1.10', kind: 'layer3', tag: 10 }, 'row-interface-vlan'],
    [{ name: 'port2', kind: 'physical', vlanid: 0 }, ''],
    [{ name: 'port3', kind: 'physical', vlanid: '' }, ''],
    [{ name: 'vlan20', kind: 'sub-interface' }, 'row-interface-vlan'],
    [{ name: 'vlan30', kind: 'vlan', status: 'disabled', topology_issues: ['Unresolved parent'] }, 'row-interface-issue'],
    [{ name: 'vlan40', kind: 'vlan', issues: [] }, 'row-interface-vlan'],
    [{ name: 'port4', kind: 'physical', extraction_status: 'PARTIAL' }, 'row-interface-issue'],
  ]
  for (const subsection of ['interfaces', 'interface_topology']) {
    for (const [row, expected] of cases) assert.equal(presentation.rowSemanticClass(row, subsection), expected, row.name)
    assert.deepEqual(presentation.sectionLegend(subsection, cases.map(([row]) => row)), [
      { label: 'Aggregate / Switch', variant: 'info' },
      { label: 'VLAN / Sub-interface', variant: 'purple' },
      { label: 'Issue', variant: 'warn' },
    ])
    assert.deepEqual(presentation.sectionLegend(subsection, [{ kind: 'aggregate', issues: ['review'] }]), [{ label: 'Issue', variant: 'warn' }])
    assert.equal(presentation.inventoryCellTone('kind', 'vlan', subsection), null)
    assert.equal(presentation.inventoryCellTone('status', 'disabled', subsection), 'muted')
    const { SourceRowsTable } = await vite.load('/src/features/report/SourceRowsTable.tsx')
    const html = renderToStaticMarkup(createElement(SourceRowsTable, {
      rows: cases.map(([row]) => row), columns: ['name', 'kind', 'status'],
      selected: null, hasSource: true, topology: subsection === 'interface_topology',
      subsection, onSelect() {},
    }))
    assert.ok(html.includes('interface-inventory-table'))
    assert.ok(html.includes('row-interface-aggregate'))
    assert.ok(html.includes('row-interface-vlan'))
    assert.ok(html.includes('row-interface-issue'))
    assert.ok(html.includes('interface-disabled-text'))
    assert.ok(html.includes('interface-issue-text'))
    assert.ok(!html.includes('fw-badge'))
    const hiddenName = renderToStaticMarkup(createElement(SourceRowsTable, {
      rows: [{ name: 'vlan1', alias: 'Servers', kind: 'vlan', topology_issues: ['Missing parent'] }],
      columns: ['alias', 'kind'], selected: null, hasSource: true,
      topology: subsection === 'interface_topology', subsection, onSelect() {},
    }))
    assert.ok(hiddenName.includes('interface-issue-text'), 'issue stays visible when the name column is hidden')
  }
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
  assert.ok(defaultColumns([{ name: 'port1', vdom: 'root', mtu: 1500 }], 'interfaces', 'fortigate').includes('mtu'))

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
  assert.deepEqual(addrTabs.map((t) => t.id), ['all', 'subnet', 'range', 'fqdn'])
})

test('systemOverviewItems extracts FortiGate, PAN-OS, and missing system metadata without guessing', () => {
  const fortigateData = {
    vendor: 'fortigate',
    summary: {
      source_metadata: {
        fortios_version: '7.2.13',
        serial_number: 'FG100E4Q17003638',
      },
    },
    sections: {
      system_global: [{ hostname: 'myinfuatforti1' }],
      system_dns: [{ primary: '1.1.1.1', secondary: '8.8.8.8' }],
      interfaces: [
        { name: 'port1', role: 'lan', ip: '192.168.1.99 255.255.255.0', status: 'up' },
        { name: 'wan1', role: 'wan', ip: '103.230.127.147 255.255.255.0', status: 'up' },
      ],
    },
  }
  assert.deepEqual(systemOverviewItems(fortigateData), [
    { label: 'Hostname', value: 'myinfuatforti1' },
    { label: 'WAN IP / Netmask', value: '103.230.127.147/255.255.255.0', detail: 'Interface: wan1' },
    { label: 'Primary DNS', value: '1.1.1.1', detail: 'Secondary: 8.8.8.8' },
    { label: 'Serial Number', value: 'FG100E4Q17003638' },
    { label: 'Firmware Version', value: '7.2.13' },
  ])

  const multiWanFallback = {
    vendor: 'fortigate',
    sections: {
      interfaces: [
        { name: 'wan1', ip: '0.0.0.0 0.0.0.0', status: 'down' },
        { name: 'wan2', ip: 'ource static any any destination static |103.230.127.57 |192.168.166.223', status: 'up' },
      ],
    },
  }
  assert.equal(systemOverviewItems(multiWanFallback)[1].value, '103.230.127.57, 192.168.166.223')

  const panosData = {
    vendor: 'palo_alto',
    hostname: 'pa-edge',
    source_version: '11.1.0',
    scopes: [{ device_serial: '007200001234' }],
    sections: {
      system_settings: [{
        hostname: 'pa-edge',
        ip_address: '198.51.100.10',
        netmask: '255.255.255.0',
        dns_setting: { servers: { primary: '9.9.9.9', secondary: '1.0.0.1' } },
      }],
    },
  }
  assert.deepEqual(systemOverviewItems(panosData), [
    { label: 'Hostname', value: 'pa-edge' },
    { label: 'Mgmt IP / Netmask', value: '198.51.100.10/255.255.255.0' },
    { label: 'Primary DNS', value: '9.9.9.9', detail: 'Secondary: 1.0.0.1' },
    { label: 'Serial Number', value: '007200001234' },
    { label: 'Firmware Version', value: '11.1.0' },
  ])

  assert.deepEqual(systemOverviewItems({ vendor: 'fortigate' }), [
    { label: 'Hostname', value: null },
    { label: 'WAN IP / Netmask', value: null },
    { label: 'Primary DNS', value: null },
    { label: 'Serial Number', value: null },
    { label: 'Firmware Version', value: null },
  ])
})

test('SourceReport Overview renders System Overview and HA without Validation card', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const html = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      summary: {
        source_metadata: {
          fortios_version: '7.2.13',
          serial_number: 'FG100E4Q17003638',
        },
      },
      sections: {
        system_global: [{ hostname: 'myinfuatforti1' }],
        system_dns: [{ primary: '1.1.1.1', secondary: '8.8.8.8' }],
        interfaces: [{ name: 'wan1', role: 'wan', ip: '103.230.127.147 255.255.255.0' }],
      },
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(html.includes('id="system-overview-title"'), 'Overview renders System & Network')
  assert.ok(!html.includes('fw-overview-validation-panel'), 'Overview omits Validation card')
  for (const expected of ['myinfuatforti1', '103.230.127.147/24', '1.1.1.1', '>Secondary DNS<', '8.8.8.8', '>WAN Interface<', 'FG100E4Q17003638', '7.2.13', '>Serial Number<']) {
    assert.ok(html.includes(expected), `Missing expected value: ${expected}`)
  }
  for (const dupLabel of ['>Hostname<', '>Model<', '>Firmware Version<']) {
    assert.ok(!html.includes(dupLabel), `Duplicate hero label should be omitted from System & Network list: ${dupLabel}`)
  }
  assert.ok(html.includes('fw-overview-device'), 'Overview renders Appliance Hero banner')
  assert.ok(html.includes('id="ha-overview-title"'), 'Overview renders High Availability section')

  const paHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'palo_alto',
      hostname: 'pa-edge',
      scopes: [{ device_serial: '007200001234' }],
      sections: {
        system_settings: [{ ip_address: '198.51.100.10', netmask: '255.255.255.0' }],
      },
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(paHtml.includes('>Serial Number<'), 'PAN-OS Overview renders Serial Number in System & Network')
  assert.ok(paHtml.includes('007200001234'), 'PAN-OS Overview renders serial number value')

  const asaHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'cisco_asa',
      hostname: 'asa-edge',
      source_metadata: { serial_number: 'ASA12345678' },
      sections: {},
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(asaHtml.includes('>Serial Number<'), 'Cisco ASA Overview renders Serial Number in System & Network')
  assert.ok(asaHtml.includes('ASA12345678'), 'Cisco ASA Overview renders serial number value')

  const missingSerialHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'juniper_srx',
      hostname: 'srx-edge',
      sections: {},
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(missingSerialHtml.includes('>Serial Number<'), 'Vendor without serial still renders Serial Number row')
  assert.ok(missingSerialHtml.includes('—'), 'Vendor without serial renders fallback dash')
})

test('Overview renders LifecycleCard and HA details; extendedSystemOverviewItems includes posture and admin ports', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')

  const fgData = {
    vendor: 'fortigate',
    source_evidence: { vendor: 'fortigate', source_text: '' },
    summary: {
      source_metadata: { hardware_model: 'FG-60F', fortios_version: '7.4.4', serial_number: 'FGT60F123' },
      lifecycle: {
        id: 'fg_lifecycle_card',
        vendor: 'fortigate',
        title: 'Lifecycle & Firmware',
        subtitle: 'Snapshot',
        source_label: 'Offline snapshot',
        needs_live_refresh: false,
        badge: { id: 'fg_lifecycle_badge', text: 'Lifecycle OK · Up to Date', variant: 'allow' },
        rows: [{ label: 'Hardware Model', value: 'FortiGate-60F' }],
      },
    },
    sections: {
      system_global: [{ hostname: 'fg-ha', admin_port: 8080, admin_sport: 8443, admin_ssh_port: 2222 }],
      ha_config: [{ mode: 'a-p', group_name: 'PROD-HA', priority: 200, session_pickup: 'enable', hbdev: 'port7' }],
      interfaces: [{ name: 'mgmt', role: 'mgmt', ip: '192.168.10.1/24' }],
    },
  }

  const ha = haOverviewInfo(fgData)
  assert.equal(ha.enabled, true)
  assert.equal(ha.title, 'a-p Cluster')
  assert.equal(ha.items.find((i) => i.label === 'Heartbeat Interfaces').value, 'port7')

  const extItems = extendedSystemOverviewItems(fgData, {
    posture: { internet: 'Connected (Direct Public IP)', internet_sub: '0.0.0.0/0 route', disk: 'Yes (Onboard SSD)', disk_sub: 'Disk logging enabled' },
  }, fgData.summary.lifecycle)
  assert.equal(extItems.find((i) => i.label === 'Model').value, 'FortiGate-60F')
  assert.equal(extItems.find((i) => i.label === 'Admin Ports').value, 'HTTPS 8443 · SSH 2222')
  assert.equal(extItems.find((i) => i.label === 'Internet Connectivity').value, 'Connected (Direct Public IP)')
  assert.equal(extItems.find((i) => i.label === 'Local Hard Disk').value, 'Yes (Onboard SSD)')

  const html = renderToStaticMarkup(createElement(SourceReport, {
    data: fgData,
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(html.includes('id="fg_lifecycle_card"'), 'Overview renders LifecycleCard')
  assert.ok(html.includes('id="fg_lifecycle_badge"'), 'LifecycleCard renders unique lifecycle badge id')
  assert.ok(html.includes('PROD-HA'), 'Overview renders HA cluster info')
  assert.ok(!html.includes('Global IP / Object'), 'Inline Where-Used expander moved to top-right Ctrl+K modal')
})

test('reportPresentation parity: PA HA group.mode, device_setup advanced_routing, FG dedicated_to mgmt IP, and System & Logs grouping', () => {
  const paData = {
    vendor: 'palo_alto',
    source_version: '11.1.0',
    sections: {
      system_settings: [{
        hostname: 'pa-gw',
        ip_address: '10.0.0.1',
        route: { entry: { nexthop: { 'ip-address': '10.0.0.254' } } },
      }],
      device_setup_settings: [{
        advanced_routing: { enable: 'yes' },
        management: { 'enable-duplicate-mac-detect': 'yes' },
      }],
      ha_configs: [{
        enabled: 'yes',
        group: { 'group-id': '7', 'peer-ip': '169.254.1.2', mode: { 'active-active': {} } },
        interface: { ha1: { port: 'ha1-a', 'ip-address': '169.254.1.1' }, ha2: { 'ip-address': '169.254.2.1' } },
      }],
    },
  }
  const ha = haOverviewInfo(paData)
  assert.equal(ha.enabled, true)
  assert.equal(ha.title, 'Active-Active Cluster')
  assert.equal(ha.items.find((i) => i.label === 'HA2 IP').value, '169.254.2.1')

  const paExt = extendedSystemOverviewItems(paData)
  assert.equal(paExt.find((i) => i.label === 'Default Gateway').value, '10.0.0.254')
  assert.equal(paExt.find((i) => i.label === 'Advanced Routing').value, 'On')
  assert.equal(paExt.find((i) => i.label === 'Duplicate IP Detect').value, 'Enable')

  const hero = applianceHeroInfo(paData, 'Palo Alto PAN-OS')
  assert.equal(hero.badges.length, 0)

  const fgMgmtData = {
    vendor: 'fortigate',
    sections: {
      ha_config: [{ mode: 'a-p', ha_mgmt_status: 'enable', ha_mgmt_interfaces: [{ interface: 'mgmt2' }] }],
      interfaces: [
        { name: 'mgmt1', role: 'mgmt', ip: '10.1.1.1/24', status: 'enable' },
        { name: 'mgmt2', dedicated_to: 'management', ip: '10.2.2.2/24', status: 'enable' },
      ],
    },
  }
  const fgExt = extendedSystemOverviewItems(fgMgmtData)
  assert.equal(fgExt.find((i) => i.label === 'Management IP').value, '10.2.2.2/24')

  const grouped = reportSections({
    fortianalyzer_settings: [{}],
    log_fortiguard_settings: [{}],
    system_password_policies: [{}],
    local_in_policies: [{}],
    saml_servers: [{}],
  })
  assert.equal(grouped.find((g) => g.label === 'System & Logs').subsections.length, 3)
  assert.equal(grouped.find((g) => g.label === 'Policies & NAT').subsections.length, 1)
  assert.equal(grouped.find((g) => g.label === 'Users & Auth').subsections.length, 1)
})

test('WiFi & Switch groups all seven FCR-parity tabs in order with NAC moved out of Policies & NAT', () => {
  const wifiSections = reportSections({
    nac_policies: [{ name: 'nac-1', assign_vlan: '200', status: 'enable' }],
    switch_port_policies: [{ name: 'port-1', mac_auth_bypass: 'enable' }],
    managed_switches: [{ switch_id: 'SW1', switch_group: 'Edge', status: 'enable' }],
    wids_profiles: [{ name: 'wids-1', ap_scan: 'enable' }],
    wtp_profiles: [{ name: 'prof-1', platform: '221E' }],
    wireless_vaps: [{ name: 'vap-1', ssid: 'Guest', status: 'disable' }],
    wireless_wtps: [{ wtp_id: 'AP1', admin: 'disable' }],
  })
  assert.equal(wifiSections.some((g) => g.label === 'Policies & NAT'), false)
  const wifiGroup = wifiSections.find((g) => g.label === 'WiFi & Switch')
  assert.ok(wifiGroup)
  assert.deepEqual(
    wifiGroup.subsections.map((s) => s.key),
    ['wireless_wtps', 'wireless_vaps', 'wtp_profiles', 'wids_profiles', 'managed_switches', 'switch_port_policies', 'nac_policies'],
  )
  assert.equal(defaultColumns([{ wtp_id: 'AP1', location: 'Lobby' }], 'wireless_wtps', 'fortigate').includes('location'), true)
  assert.equal(defaultColumns([{ name: 'vap-1', schedule: 'always' }], 'wireless_vaps', 'fortigate').includes('schedule'), true)
  assert.equal(defaultColumns([{ name: 'prof-1', platform: '221E' }], 'wtp_profiles', 'fortigate').includes('platform'), true)
  assert.equal(defaultColumns([{ name: 'wids-1', ap_scan: 'enable' }], 'wids_profiles', 'fortigate').includes('ap_scan'), true)
  assert.equal(defaultColumns([{ switch_id: 'SW1', firmware_provision_version: '7.4.2' }], 'managed_switches', 'fortigate').includes('firmware_provision_version'), true)
  assert.equal(defaultColumns([{ name: 'port-1', guest_vlan: 'guest' }], 'switch_port_policies', 'fortigate').includes('guest_vlan'), true)
  assert.equal(defaultColumns([{ name: 'nac-1', assign_vlan: '200' }], 'nac_policies', 'fortigate').includes('assign_vlan'), true)

  assert.equal(presentation.inventoryCellTone('ap_scan', 'enable'), null)
  assert.equal(presentation.inventoryCellTone('admin', 'disable'), 'muted')
  assert.equal(presentation.inventoryCellTone('mac_auth_bypass', 'disable'), 'muted')
  assert.equal(presentation.rowSemanticClass({ wtp_id: 'AP1', admin: 'disable' }, 'wireless_wtps'), '')
  assert.deepEqual(
    presentation.sectionLegend('wireless_vaps', [{ name: 'vap-1', status: 'disable' }]),
    [],
  )
})

test('SD-WAN groups under Interfaces & Network after interface_topology rather than Additional sections', () => {
  const groups = reportSections({
    interfaces: [{ name: 'wan1' }],
    interface_topology: [{ name: 'wan1' }],
    sdwan: [{ vdom: 'root', status: 'enable', zones: [], members: [], health_checks: [], services: [] }],
    routes: [{ route_id: 1 }],
  })
  assert.equal(groups.some((g) => g.label === 'Other Configurations'), false)
  const net = groups.find((g) => g.label === 'Interfaces & Network')
  assert.ok(net)
  assert.deepEqual(
    net.subsections.map((s) => s.key),
    ['interfaces', 'interface_topology', 'sdwan', 'routes'],
  )
  assert.equal(fieldLabel('sdwan'), 'SD-WAN')
})

test('System & Logs singletons render KeyValueGrid with FortiOS decoding while multi-row sections stay tables, and many tabs wrap directly without More dropdown', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const sysHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        system_global: [{ hostname: 'fg-edge', timezone: '57', admintimeout: 60, admin_sport: 8443 }],
        snmp_communities: [{ id: 1, vdom: 'root' }, { id: 2, vdom: 'root' }],
      },
    },
    activeSection: 'System & Logs',
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(sysHtml.includes('fw-singleton-grid-wrap'))
  assert.ok(sysHtml.includes('Identity &amp; Locale'))
  assert.ok(sysHtml.includes('Admin Access &amp; Timeouts'))
  assert.ok(sysHtml.includes('57 — (GMT+8:00) Kuala Lumpur, Singapore'))
  assert.ok(sysHtml.includes('60 min'))
  assert.ok(!sysHtml.includes('report-table-wrap'))

  const objectsHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        addresses: [{ name: 'a1' }],
        address_groups: [{ name: 'g1' }],
        services: [{ name: 's1' }],
        service_groups: [{ name: 'sg1' }],
        schedules: [{ name: 'sch1' }],
        virtual_servers: [{ name: 'vs1' }],
        wildcard_fqdns: [{ name: 'wf1' }],
        traffic_shapers: [{ name: 'ts1' }],
      },
    },
    activeSection: 'Objects',
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(!objectsHtml.includes('More ('))
  assert.ok(objectsHtml.includes('Wildcard FQDNs (1)'))
  assert.ok(objectsHtml.includes('Traffic shapers (1)'))

  const threatHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        system_global: [{ hostname: 'fg-edge' }],
        system_dns: [{ primary: '1.1.1.1' }],
        system_ntp: [{ ntpsync: 'enable' }],
        ha_config: [{ mode: 'standalone' }],
        syslog_settings: [{ status: 'disable' }],
        log_settings: [{ fwpolicy_implicit_log: 'enable' }],
        log_threat_weights: [{
          vdom: 'root',
          status: null,
          blocked_connection: null,
          explicit_fields: ['web', 'application'],
          additional_settings: {},
          level: { low: 5, medium: 10, explicit_fields: ['low', 'medium'], additional_settings: {} },
          web: [{ category: 2, level: 'high', explicit_fields: ['category', 'level'], additional_settings: {}, cli_vdom: 'root' }],
          application: [{ category: 6, level: 'medium', explicit_fields: ['category', 'level'], additional_settings: {}, cli_vdom: 'root' }],
        }],
      },
    },
    activeSection: 'System & Logs',
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(!threatHtml.includes('More ('))
  assert.match(threatHtml, />Logging<\/button>/)
  assert.ok(!threatHtml.includes('Logging ('))

  const threatViewHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        log_threat_weights: [{
          vdom: 'root',
          status: null,
          blocked_connection: null,
          explicit_fields: ['web'],
          additional_settings: {},
          level: { low: 5, medium: 10, explicit_fields: ['low', 'medium'], additional_settings: {} },
          web: [{ category: 2, level: 'high', explicit_fields: ['category', 'level'], additional_settings: {}, cli_vdom: 'root' }],
        }],
      },
    },
    activeSection: 'System & Logs',
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(!threatViewHtml.includes('5 fields'))
  assert.ok(threatViewHtml.includes('fw-singleton-datatable-wrap'))
  assert.ok(threatViewHtml.includes('Web (1)'))
  assert.ok(threatViewHtml.includes('high'))
  assert.ok(!threatViewHtml.includes('Explicit Fields'))
  assert.ok(!threatViewHtml.includes('Additional Settings'))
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

test('singletonPropertyGroups and SingletonPropertyGrid group system_settings by domain, unpack nested tables, strip XML artifacts, and normalize disable flags', async () => {
  const { SingletonPropertyGrid } = await vite.load('/src/features/report/SingletonPropertyGrid.tsx')
  const row = {
    hostname: 'klfo-fw',
    device: 'localhost.localdomain',
    domain: 'labuanfsa.gov.my',
    timezone: 'Asia/Kuala_Lumpur',
    name: 'system',
    type: 'static',
    ip_address: '10.1.11.16',
    netmask: '255.255.255.0',
    default_gateway: '10.1.11.15',
    permitted_ip: '10.1.2.0/24, 10.1.11.0/24',
    update_server: 'updates.paloaltonetworks.com',
    login_banner: 'LINE ONE\nLINE TWO',
    'Source inventory order': 223,
    additional_settings: {
      authentication_profile: 'Cisco_DUO_Radius',
      device_telemetry: {
        device_health_performance: 'yes',
        product_usage: 'yes',
        region: 'americas',
      },
      update_schedule: {
        anti_virus: { recurring: { hourly: { action: 'download-and-install', at: '45' } } },
        wildfire: { recurring: { every_hour: { action: 'download-and-install', at: '1' } } },
      },
    },
    service: {
      disable_http: 'yes',
      disable_https: 'no',
      disable_telnet: 'yes',
    },
    snmp_setting: {
      access_setting: {
        version: {
          v3: {
            users: {
              entry: {
                '@attributes': { name: 'zabbix' },
                view: 'zabbixviewsetup',
              },
            },
          },
        },
      },
    },
  }

  const grouped = presentation.singletonPropertyGroups(row, 'system_settings', 'panos')
  assert.deepEqual(
    grouped.groups.map((g) => g.title),
    ['Device Identity', 'Management Network', 'Updates & Services', 'Login Banner', 'Device Telemetry', 'Additional Settings', 'Service', 'Snmp Setting'],
  )
  assert.equal(grouped.metadataFields.length, 1)
  assert.equal(grouped.metadataFields[0].label, 'Source Inventory Order')

  const bannerField = grouped.groups.find((g) => g.title === 'Login Banner')?.fields[0]
  assert.equal(bannerField?.wide, true)

  const telemetryGroup = grouped.groups.find((g) => g.title === 'Device Telemetry')
  assert.ok(telemetryGroup?.fields.every((f) => !f.label.includes('Device Telemetry')))

  const updateTable = grouped.tables.find((t) => t.title === 'Update Schedule')
  assert.ok(updateTable)
  assert.deepEqual(updateTable.columns, ['component', 'configuration'])
  assert.equal(updateTable.rows.length, 2)

  const snmpField = grouped.groups.find((g) => g.title === 'Snmp Setting')?.fields[0]
  assert.ok(snmpField)
  assert.ok(!snmpField.value.includes('@Attributes'))
  assert.ok(!snmpField.value.includes('Entry:'))

  const html = renderToStaticMarkup(createElement(SingletonPropertyGrid, { row, subsection: 'system_settings', vendor: 'panos' }))
  assert.ok(html.includes('fw-property-row-wide'))
  assert.match(html, /<dt>Http<\/dt><dd[^>]*>Disabled<\/dd>/)
  assert.match(html, /<dt>Https<\/dt><dd[^>]*>Enabled<\/dd>/)
  assert.ok(html.includes('fw-singleton-datatable-wrap'))
  assert.ok(!html.includes('fw-singleton-subtable'))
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


test('HA overview distinguishes confirmed standalone from unreported configuration', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  for (const [vendor, sections, expected] of [
    ['fortigate', { ha_config: [{ mode: 'standalone' }] }, 'Standalone'],
    ['palo_alto', { ha_configs: [{ enabled: 'no' }] }, 'Standalone'],
    ['fortigate', {}, 'Not reported'],
    ['palo_alto', { ha_configs: [{}] }, 'Not reported'],
  ]) {
    const data = { vendor, sections, summary: {} }
    const info = haOverviewInfo(data)
    assert.equal(info.enabled, false)
    assert.equal(info.items[0].value ?? 'Not reported', expected)
    const html = renderToStaticMarkup(createElement(SourceReport, {
      data, excelProfile: 'fast', onExcelProfileChange() {}, exporting: false, exportStatus: '', onExport() {},
    }))
    const panel = html.match(/<section[^>]*aria-labelledby="ha-overview-title"[\s\S]*?<\/section>/)?.[0]
    assert.ok(panel)
    assert.ok(panel.includes('fw-overview-properties'))
    assert.ok(panel.includes(expected))
    assert.ok(!panel.includes('Not Enabled'))
  }
  const enabled = haOverviewInfo({ vendor: 'palo_alto', sections: { ha_configs: [{ enabled: 'yes' }] } })
  assert.equal(enabled.enabled, true)
  assert.equal(enabled.items.find(item => item.label === 'Mode').value, null)
  assert.ok(!enabled.items.some(item => item.label === 'Local State'))
})


test('coverage status filters preserve distinct vendor states and hide technical paths by default', () => {
  const rows = ['EXTRACTED', 'PARTIAL', 'SOURCE_ONLY', 'NOT_PRESENT', 'TYPED', 'MODEL_GAP', 'PARSE_ERROR'].map(status => ({ domain: 'test', status, source_records: 1, typed_objects: 0, unknown_paths: [] }))
  const tabs = presentation.subtypeFilterTabs('extraction_coverage', rows)
  assert.equal(tabs[0].count, rows.length)
  assert.equal(tabs.find(tab => tab.id === 'EXTRACTED').label, 'Extracted')
  assert.equal(tabs.find(tab => tab.id === 'MODEL_GAP').count, 1)
  assert.equal(presentation.rowSubtypeId('source_inventory', { extraction_status: 'TYPED' }), 'TYPED')
  assert.equal(presentation.inventoryCellTone('status', 'EXTRACTED', 'extraction_coverage'), null)
  assert.equal(presentation.inventoryCellTone('status', 'PARTIAL', 'extraction_coverage'), 'warn')
  assert.ok(!defaultColumns(rows, 'extraction_coverage', 'palo_alto').includes('unknown_paths'))
  assert.ok(rowColumns(rows, 'extraction_coverage', 'palo_alto').includes('unknown_paths'))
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


test('PAN-OS interface quick view prioritizes management access and routing context', () => {
  const rows = [
    { name: 'ethernet1/1', scope: 'device:fw', kind: 'physical', ip: ['192.0.2.1/24'],
      zone: ['Untrust'], tag: null, virtual_routers: ['vr1'], status: 'EXTRACTED',
      interface_management_access: 'HTTPS, SSH, PING', management_profile: 'mgmt',
      management_permitted_ips: ['192.0.2.0/24'], lacp: {}, mtu: 1500, parent: null },
    { name: 'ethernet1/1.10', scope: 'device:fw', kind: 'subinterface', ip: [], tag: 10,
      zone: [], virtual_routers: [], interface_management_access: 'Not configured', status: 'EXTRACTED' },
  ]
  for (const section of ['interfaces', 'interface_topology']) {
    assert.deepEqual(defaultColumns(rows, section, 'palo_alto'),
      ['name', 'kind', 'ip', 'tag', 'zone', 'virtual_routers', 'interface_management_access'])
    const available = rowColumns(rows, section, 'palo_alto')
    for (const key of ['status', 'management_profile', 'management_permitted_ips', 'mtu', 'parent']) assert.ok(available.includes(key), key)
    assert.ok(defaultColumns([...rows, { ...rows[0], scope: 'device:other' }], section, 'palo_alto').includes('scope'))
    assert.ok(!defaultColumns([rows[0]], section, 'palo_alto').includes('tag'))
    assert.equal(fieldLabel('interface_management_access'), 'Management access')
  }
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
  assert.ok(rowColumns([{ vdom: 'root', bgp_as: 0, router_id: null }], 'router_bgp', 'fortigate').includes('router_id'))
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

test('compact FortiGate singleton preserves scope and redaction and groups HA heartbeat evidence', async () => {
  const { SingletonPropertyGrid } = await vite.load('/src/features/report/SingletonPropertyGrid.tsx')
  const settings = { vdom: 'root', sip_nat_trace: 'disable', additional_settings: { gui_dns_database: 'enable', gui_ips: 'enable', other: 'raw-value' } }
  const html = renderToStaticMarkup(createElement(SingletonPropertyGrid, { row: settings, subsection: 'system_settings', vendor: 'fortigate' }))
  assert.match(html, /GUI feature visibility/)
  assert.match(html, /<dt>DNS database<\/dt><dd[^>]*>Enabled<\/dd>/)
  assert.match(html, /<dt>SIP NAT trace<\/dt><dd[^>]*>Disabled<\/dd>/)
  assert.match(html, /raw-value/)
  const ha = presentation.singletonPropertyGroups({ object_id: 'opaque-id', vdom: 'root', hbdev: 'ha1 50 ha2 50', password_configured: false }, 'ha_config', 'fortigate')
  assert.deepEqual(ha.tables[0].rows, [{ interface: 'ha1', priority: '50' }, { interface: 'ha2', priority: '50' }])
  assert.equal(ha.metadataFields[0].value, 'opaque-id')
  const malformed = presentation.singletonPropertyGroups({ hbdev: 'ha1 ha2' }, 'ha_config', 'fortigate')
  assert.equal(malformed.tables.length, 0)
  assert.equal(malformed.groups[0].fields[0].value, 'ha1 ha2')
  const password = renderToStaticMarkup(createElement(SingletonPropertyGrid, { row: { status: 'enable', expire_day: 45, reuse_password: '[REDACTED]', password: 'secret' }, subsection: 'system_password_policies', vendor: 'fortigate' }))
  assert.match(password, /45 days/)
  assert.match(password, /Redacted/)
  assert.doesNotMatch(password, /secret/)
})


test('System & Logs categories preserve raw keys and distinguish inventories from configuration', async () => {
  const { navigationGroups } = await vite.load('/src/features/report/securityProfiles/categories.ts')
  const { SYSTEM_LOG_CATEGORIES, isSystemInventorySection } = presentation
  const keys = ['automation_actions', 'system_global', 'system_dns', 'snmp_users', 'ha_config', 'log_settings', 'email_server_profiles', 'future_system_config']
  const groups = navigationGroups(keys, { General: 'system_dns' }, SYSTEM_LOG_CATEGORIES)
  assert.deepEqual(groups.map(group => group.label), ['General', 'HA', 'Monitoring', 'Logging', 'Automation', 'Server Profiles', 'Other'])
  assert.equal(groups[0].target, 'system_dns')
  assert.deepEqual(groups.flatMap(group => group.items).sort(), [...keys].sort())
  assert.equal(new Set(Object.values(SYSTEM_LOG_CATEGORIES).flat()).size, Object.values(SYSTEM_LOG_CATEGORIES).flat().length)
  assert.equal(isSystemInventorySection('snmp_users'), true)
  assert.equal(isSystemInventorySection('automation_actions'), true)
  assert.equal(isSystemInventorySection('system_dns'), false)
  const juniper = navigationGroups(['juniper_chassis_cluster', 'juniper_redundancy_groups'], {}, SYSTEM_LOG_CATEGORIES)
  assert.equal(juniper.length, 1)
  assert.equal(juniper[0].label, 'HA')
})

test('global singleton labels retain source values and group management properties', () => {
  const model = presentation.singletonPropertyGroups({ hostname: 'fw1', admin_sport: 8443, management_port_use_admin_sport: 'disable', admin_https_redirect: 'disable', admin_server_cert: 'self-sign' }, 'system_global', 'fortigate')
  const admin = model.groups.find(group => group.title === 'Admin Access & Timeouts')
  assert.equal(admin.fields.find(field => field.key === 'admin_sport').label, 'Admin HTTPS port')
  assert.equal(presentation.singletonDisplayValue(admin.fields.find(field => field.key === 'admin_https_redirect'), 'system_global').value, 'Disabled')
  assert.equal(admin.fields.find(field => field.key === 'management_port_use_admin_sport').value, 'disable')
})


test('singleton property tables keep paired fields and span incomplete or wide rows', async () => {
  const { SingletonPropertyGrid } = await vite.load('/src/features/report/SingletonPropertyGrid.tsx')
  const html = renderToStaticMarkup(createElement(SingletonPropertyGrid, {
    row: { first: 'one', second: 'two', third: 'three', banner: 'long line\\n'.repeat(20), final: 'last' },
    subsection: 'example',
  }))
  assert.match(html, /<dl class="fw-property-table" data-property-columns="auto">/)
  assert.match(html, /class="fw-property-row"><dt>First<\/dt>/)
  assert.match(html, /class="fw-property-row"><dt>Second<\/dt>/)
  assert.match(html, /class="fw-property-row fw-property-row-full"><dt>Third<\/dt>/)
  assert.match(html, /class="fw-property-row fw-property-row-full fw-property-row-wide"><dt>Banner<\/dt>/)
  assert.match(html, /class="fw-property-row fw-property-row-full"><dt>Final<\/dt>/)
  assert.doesNotMatch(html, /data-workspace-viewport|data-virtualized/)
})


test('singleton property table shares inventory table border and surface tokens', () => {
  const propertyCss = readFileSync(new URL('../../../src/components/common/PropertyTable.css', import.meta.url), 'utf8')
  const tableCss = readFileSync(new URL('../../../src/components/common/DataTable.module.css', import.meta.url), 'utf8')
  const rule = propertyCss.match(/\.fw-property-table\s*\{([^}]*)\}/)?.[1] ?? ''
  assert.match(rule, /border:\s*1px solid var\(--table-outer-border\)/)
  assert.match(rule, /background:\s*var\(--table-border\)/)
  assert.match(rule, /gap:\s*1px/)
  assert.match(tableCss, /border:\s*1px solid var\(--table-outer-border\)/)
  assert.match(tableCss, /border-right:\s*1px solid var\(--table-border\)/)
  assert.match(propertyCss, /\.fw-property-row > dt\s*\{[^}]*background:\s*var\(--surface-muted\)/)
})


test('Overview property formatting preserves raw source evidence and qualifies connectivity', () => {
  const raw = [
    { label: 'WAN IP / Netmask', value: '192.0.2.2/255.255.255.0', detail: 'Interface: wan1' },
    { label: 'Primary DNS', value: '1.1.1.1', detail: 'Secondary: 8.8.8.8' },
    { label: 'Internet Connectivity', value: 'Connected (Direct Public IP)', detail: 'public WAN evidence' },
  ]
  const snapshot = structuredClone(raw)
  const result = presentation.overviewPropertyItems(raw)
  assert.deepEqual(raw, snapshot)
  assert.deepEqual(result.map(({ label, value }) => [label, value]), [
    ['WAN IP / Prefix', '192.0.2.2/24'], ['WAN Interface', 'wan1'],
    ['Primary DNS', '1.1.1.1'], ['Secondary DNS', '8.8.8.8'],
    ['Internet Connectivity', 'Direct public IP configured'],
  ])
  assert.equal(result.at(-1).detail, 'public WAN evidence')
  const invalid = { label: 'WAN IP / Netmask', value: '192.0.2.2/255.0.255.0', detail: 'wan2: 192.0.2.3' }
  assert.deepEqual(presentation.overviewPropertyItems([invalid]), [invalid])
})

test('interface display sorting is natural across vendor naming conventions', () => {
  for (const names of [
    ['port1', 'port2', 'port10'],
    ['ethernet1/1', 'ethernet1/2', 'ethernet1/10'],
    ['GigabitEthernet1/1', 'GigabitEthernet1/2', 'GigabitEthernet1/10'],
    ['ge-0/0/1', 'ge-0/0/2', 'ge-0/0/10'],
    ['eth1', 'eth2', 'eth10'],
  ]) {
    const rows = [names[2], names[0], names[1]].map(name => ({ name }))
    const before = structuredClone(rows)
    assert.deepEqual([...rows].sort(presentation.compareInterfaceNames).map(row => row.name), names)
    assert.deepEqual(rows, before)
  }
})

test('default topology order sorts roots naturally and numeric logical children without flattening', () => {
  const rows = [
    { name: 'port10', topology_id: 'p10' },
    { name: 'Zulu', kind: 'vlan', vlanid: 10, topology_id: 'v10', topology_parent_id: 'p2' },
    { name: 'port2', topology_id: 'p2' },
    { name: 'Alpha', kind: 'vlan', vlanid: 20, topology_id: 'v20', topology_parent_id: 'p2' },
    { name: 'port1', topology_id: 'p1' },
    { name: 'Beta', kind: 'vlan', vlanid: '10', topology_id: 'v10b', topology_parent_id: 'p2' },
    { name: 'vpn1', kind: 'vpn', tag: 1, topology_id: 'vpn', topology_parent_id: 'p2' },
    { name: 'port2.0', unit: 0, topology_id: 'u0', topology_parent_id: 'p2' },
    { name: 'port2.3', kind: 'subinterface', topology_id: 'u3', topology_parent_id: 'p2' },
    { name: 'port2.11', kind: 'subinterface', topology_id: 'u11', topology_parent_id: 'p2' },
  ]
  const before = structuredClone(rows)
  const ids = items => items.map(row => row.topology_id)
  const opts = { searching: false, collapsedIds: new Set() }
  assert.deepEqual(ids(interfaceTopologyViewRows(rows, rows, opts)), ['p1', 'p2', 'vpn', 'u0', 'u3', 'v10b', 'v10', 'u11', 'v20', 'p10'])
  assert.deepEqual(ids(interfaceTopologyViewRows(rows, rows, { ...opts, collapsedIds: new Set(['p2']) })), ['p1', 'p2', 'p10'])
  assert.deepEqual(ids(interfaceTopologyViewRows(rows, [rows[1], rows[3]], { ...opts, searching: true })), ['p2', 'v10', 'v20'])
  assert.deepEqual(ids(interfaceTopologyViewRows(rows, rows, { ...opts, sortKey: 'name', ascending: false })).slice(0, 2), ['p10', 'p2'])
  assert.deepEqual(rows, before)
})


test('policy defaults preserve active match restrictions and hide technical metadata across vendors', () => {
  const common = { name: 'Rule', source_addresses: ['any'], destination_addresses: ['any'], services: ['HTTPS'], action: 'allow' }
  const examples = [
    ['fortigate', { ...common, rule_order: 1, policy_id: 5, vdom: 'root', effective_action: 'accept', effective_status: 'enable', nat: false, internet_service: 'enable', internet_service_name: ['Microsoft-Web'], internet_service_catalog: { large: true }, schedule: 'always', logtraffic: 'all' },
      ['rule_order', 'policy_id', 'internet_service', 'internet_service_name', 'nat', 'effective_action', 'effective_status'], ['vdom', 'action', 'internet_service_catalog', 'schedule', 'logtraffic']],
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
      assert.ok(all.includes(key), vendor + ': hidden field inaccessible ' + key)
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
