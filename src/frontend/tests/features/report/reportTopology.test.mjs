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
  assert.equal(fieldLabel('topology_parent_id'), 'Topology Parent ID')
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
  assert.ok(presentation.rowSemanticClass({ status: 'enable', kind: 'aggregate' }, 'interfaces'))
  assert.ok(presentation.rowSemanticClass({ status: 'enable', kind: 'vlan', vlanid: 10 }, 'interfaces'))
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
    assert.ok(html.includes('interface-issue-text'))
    const hiddenName = renderToStaticMarkup(createElement(SourceRowsTable, {
      rows: [{ name: 'vlan1', alias: 'Servers', kind: 'vlan', topology_issues: ['Missing parent'] }],
      columns: ['alias', 'kind'], selected: null, hasSource: true,
      topology: subsection === 'interface_topology', subsection, onSelect() {},
    }))
    assert.ok(hiddenName.includes('interface-issue-text'), 'issue stays visible when the name column is hidden')
  }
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

test('PAN-OS interface quick view prioritizes management access and routing context', () => {
  const rows = [
    { name: 'ethernet1/1', scope: 'device:fw', kind: 'physical', ip: ['192.0.2.1/24'],
      zone: ['Untrust'], tag: null, virtual_routers: ['vr1'], status: 'EXTRACTED',
      interface_management_access: 'HTTPS, SSH, PING', management_profile: 'mgmt',
      management_permitted_ips: ['192.0.2.0/24'], lacp: {}, mtu: 1500, parent: null },
    { name: 'ethernet1/1.10', scope: 'device:fw', kind: 'subinterface', ip: [], tag: 10, parent: 'ethernet1/1',
      zone: [], virtual_routers: [], interface_management_access: 'Not configured', status: 'EXTRACTED' },
  ]
  for (const section of ['interfaces', 'interface_topology']) {
    assert.deepEqual(defaultColumns(rows, section, 'palo_alto'),
      ['name', 'kind', ...(section === 'interface_topology' ? ['parent'] : []), 'ip', 'tag', 'zone', 'virtual_routers', 'interface_management_access'])
    const available = rowColumns(rows, section, 'palo_alto')
    for (const key of ['status', 'management_profile', 'management_permitted_ips', 'mtu', 'parent']) assert.ok(available.includes(key), key)
    assert.ok(defaultColumns([...rows, { ...rows[0], scope: 'device:other' }], section, 'palo_alto').includes('scope'))
    assert.ok(!defaultColumns([rows[0]], section, 'palo_alto').includes('tag'))
    assert.equal(fieldLabel('interface_management_access'), 'Management access')
  }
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


test('table-first topology exposes reported parent names without inventing attachments across vendors', () => {
  for (const vendor of ['fortigate', 'palo_alto', 'juniper_srx', 'cisco_asa', 'cisco_ftd', 'checkpoint']) {
    const rows = [{ name: 'uplink', kind: 'physical', parent: null }, { name: 'vlan20', kind: 'subinterface', parent: 'uplink' }]
    assert.ok(defaultColumns(rows, 'interface_topology', vendor).includes('parent'), vendor)
    assert.ok(!defaultColumns([{ name: 'uplink', kind: 'physical', parent: null }], 'interface_topology', vendor).includes('parent'), vendor)
  }
})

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
