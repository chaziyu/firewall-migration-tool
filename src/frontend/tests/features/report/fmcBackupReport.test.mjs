import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('FMC settings use FortiGate system categories and retain other subsections', async () => {
  const { SectionNavigation } = await vite.load('/src/features/report/components/SectionNavigation.tsx')
  const { fmcSettingsTabId } = await vite.load('/src/features/report/fmcSettingsPresentation.ts')
  const changes = []
  const props = {
    visibleObjectTabs: ['fmc_system_configuration', 'access_control_logging_settings'],
    activeObjectSection: 'fmc_system_configuration',
    tabRawCount: () => 1, tabLabel: () => 'Access Control Logging',
    categoryChoices: { General: 'fmc_system_configuration' },
    categoryMapping: { General: ['fmc_system_configuration'] },
    fmcSettingsTab: 'SNMP',
    onFmcSettingsTabChange: tab => changes.push(tab),
    onSelectSubsection: item => changes.push(item),
  }
  const html = renderToStaticMarkup(createElement(SectionNavigation, props))
  assert.equal((html.match(/role="tablist"/g) ?? []).length, 1)
  assert.equal((html.match(/role="tab"/g) ?? []).length, 4)
  assert.match(html, /aria-selected="true"[^>]*>Monitoring<\/button>/)
  for (const label of ['General', 'HA Configuration', 'Logging', 'Monitoring']) {
    assert.ok(html.includes(label))
  }
  const navigation = SectionNavigation(props)
  const tabBar = navigation.props.children.find(Boolean)
  tabBar.props.onChange(fmcSettingsTabId('Logging'))
  tabBar.props.onChange('access_control_logging_settings')
  assert.deepEqual(changes, ['Logging', 'access_control_logging_settings'])
  changes.length = 0
  const inactive = SectionNavigation({ ...props, activeObjectSection: 'access_control_logging_settings' })
  inactive.props.children.find(Boolean).props.onChange(fmcSettingsTabId('Session Timeouts'))
  assert.deepEqual(changes, ['Session Timeouts', 'fmc_system_configuration'])
  const general = renderToStaticMarkup(createElement(SectionNavigation, { ...props, fmcSettingsTab: 'Settings' }))
  for (const label of ['Settings', 'Session Timeouts']) assert.ok(general.includes(label))
  const logging = renderToStaticMarkup(createElement(SectionNavigation, { ...props, fmcSettingsTab: 'Logging' }))
  assert.ok(logging.includes('Access Control Logging'))
})

test('FMC scalar settings use shared property cards and retain evidence in print', async () => {
  const { FmcSystemSettingsView } = await vite.load('/src/features/report/FmcSystemSettingsView.tsx')
  const rows = [
    { category: 'General', value: false, status: 'Unverified', source_plane: 'fmc-backup-lina',
      presentation: { label: 'Feature', kind: 'enabled' } },
    { category: 'General', value: 0, presentation: { label: 'Counter', kind: 'text' } },
    { category: 'General', value: true, source_plane: 'fmc-backup-lina', presentation: { label: 'Shared setting', kind: 'enabled' } },
    { category: 'General', value: true, source_plane: 'fmc-backup-vms', presentation: { label: 'Shared setting', kind: 'enabled' } },
    { category: 'Session Timeouts', value: 0, presentation: { label: 'Connection', kind: 'duration', key: 'conn' } },
  ]
  const html = renderToStaticMarkup(createElement(FmcSystemSettingsView, { rows }))
  const screen = html.split('class="fmc-settings-print"')[0]
  assert.match(screen, /title="Export this settings tab to CSV"/)
  const emptyTab = renderToStaticMarkup(createElement(FmcSystemSettingsView, { rows, tab: 'Logging' }))
  assert.match(emptyTab, /disabled="" title="Export this settings tab to CSV"/)
  assert.match(screen, /fw-singleton-card/)
  assert.match(screen, /data-property-table/)
  assert.match(screen, /View source details for Feature/)
  assert.match(screen, /Disabled/)
  assert.match(screen, />0<\/button>/)
  assert.match(screen, /fmc-property-qualifier">LINA</)
  assert.match(screen, /fmc-property-qualifier">VMS</)
  assert.doesNotMatch(screen, /View source details for Connection/)
  assert.match(html, /fmc-settings-print/)
  assert.match(html, /Session Timeouts/)
})

test('FMC archived metadata uses one disclosure heading and preserves source actions', async () => {
  const { FmcSystemSettingsView } = await vite.load('/src/features/report/FmcSystemSettingsView.tsx')
  const id = '01234567-89ab-cdef-0123-456789abcdef'
  const rows = [
    { category: 'General', value: { status: 'resolved', name: id }, source_plane: 'fmc-backup-lina', status: 'Archived',
      presentation: { label: 'Device identifier', kind: 'reference', visibility: 'evidence' } },
    { category: 'General', value: { status: 'resolved', name: 'revision-2' },
      presentation: { label: 'Revision identifier', kind: 'reference', visibility: 'evidence' } },
  ]
  const screen = renderToStaticMarkup(createElement(FmcSystemSettingsView, { rows })).split('class="fmc-settings-print"')[0]
  assert.match(screen, /<details class="ui-collapsible fmc-settings-metadata">/)
  assert.match(screen, /<summary class="ui-collapsible-summary">/)
  assert.match(screen, /2 fields/)
  assert.equal((screen.match(/Archived identifiers and metadata/g) ?? []).length, 1)
  assert.doesNotMatch(screen, /<h4[^>]*>Archived identifiers and metadata/)
  assert.match(screen, /data-property-table/)
  assert.ok(screen.includes(id))
  assert.match(screen, /View source details for Device identifier/)
  assert.match(screen, /View source details for Revision identifier/)
  const single = renderToStaticMarkup(createElement(FmcSystemSettingsView, { rows: rows.slice(0, 1) }))
  assert.match(single, /1 field<\/span>/)
  const empty = renderToStaticMarkup(createElement(FmcSystemSettingsView, { rows: [] }))
  assert.doesNotMatch(empty, /fmc-settings-metadata/)
  assert.match(empty, /No displayable archived settings reported/)
})

test('unified diagnostics keep only coverage and inventory beside findings', async () => {
  const { reportSections } = await vite.load('/src/features/report/presentation/sectionGrouping.ts')
  const sections = { _diagnostic_references_in_findings: true, extraction_coverage: [{ source_path: 'objects' }],
    source_inventory: [{ source_path: 'objects', extraction_status: 'EXTRACTED' }],
    unresolved_references: [{ reference: 'missing' }], validation: [{ severity: 'info' }] }
  for (const vendor of ['fortigate', 'palo_alto', 'juniper_srx', 'cisco_asa', 'cisco_ftd', 'checkpoint']) {
    const diagnostics = reportSections(sections, {}, vendor).find(group => group.label === 'Diagnostics & Coverage')
    assert.deepEqual(diagnostics.subsections.map(item => item.key), ['extraction_coverage', 'source_inventory'])
  }
})

test('FMC findings retain status, scope and CSV evidence in the shared report', async () => {
  const { reportSections, rowSubtypeId, subtypeFilterTabs } = await vite.load('/src/features/report/presentation/sectionGrouping.ts')
  const { defaultColumns } = await vite.load('/src/features/report/presentation/columns.ts')
  const { csvEscape } = await vite.load('/src/features/report/reportCsv.ts')
  const rows = [
    { source_name: 'group', source_id: 'id', source_field: 'members', reference: '=unsafe',
      status: 'UNRESOLVED', resolution_status: 'UNRESOLVED', resolution_label: 'Missing from source',
      resolution_reason: 'The backup may be incomplete.', domain_id: 'domain' },
    { source_name: 'rule', resolution_status: 'AMBIGUOUS' },
  ]
  assert.equal(rowSubtypeId('unresolved_references', rows[0], 'cisco_ftd'), 'UNRESOLVED')
  assert.deepEqual(subtypeFilterTabs('unresolved_references', rows, 'cisco_ftd').map(t => t.label),
    ['All', 'Missing from source', 'Ambiguous'])
  const columns = defaultColumns(rows, 'unresolved_references', 'cisco_ftd')
  for (const key of ['reference', 'status', 'resolution_reason', 'domain_id']) assert.ok(columns.includes(key))
  const { rowColumns } = await vite.load('/src/features/report/presentation/columns.ts')
  assert.ok(rowColumns(rows, 'unresolved_references', 'cisco_ftd').includes('source_id'))
  assert.ok(!columns.includes('source_id'))
  assert.equal(csvEscape(rows[0].reference), "'=unsafe")
  assert.equal(csvEscape('one,"two"'), '"one,""two"""')
  const groups = reportSections({ unresolved_references: rows, inspection_policies: [{}],
    archived_vpn_evidence: [{}], archived_ha_evidence: [{}], system_settings: [{}] }, {}, 'cisco_ftd')
  assert.deepEqual(groups.map(g => g.label), ['Diagnostics & Coverage', 'Security Profiles', 'VPN', 'System & Logs'])
})

test('FMC filter controls use keyboard-accessible buttons and shared tab navigation', async () => {
  const { TabBar } = await vite.load('/src/components/templates/TabBar.tsx')
  const { tabKeyboard } = await vite.load('/src/components/common/tabKeyboard.ts')
  const html = renderToStaticMarkup(createElement(TabBar, { selectionMode: 'filter',
    ariaLabel: 'Object type filters', activeId: 'all', onChange() {},
    tabs: [{ id: 'all', label: 'All' }, { id: 'UNRESOLVED', label: 'Missing from source' }] }))
  assert.match(html, /role="group" aria-label="Object type filters"/)
  assert.match(html, /<button[^>]*aria-pressed="false"/)
  const actions = []
  const tabs = [0, 1, 2].map(i => ({ focus() { actions.push('focus' + i) }, click() { actions.push('click' + i) } }))
  const target = { ownerDocument: { activeElement: tabs[0] }, querySelectorAll: () => tabs }
  tabKeyboard({ key: 'ArrowLeft', currentTarget: target, preventDefault() { actions.push('prevent') } })
  assert.deepEqual(actions, ['prevent', 'focus2', 'click2'])
})

test('deferred-only FTD navigation keeps counts stable when canonical rows arrive', async () => {
  const { reportSections } = await vite.load('/src/features/report/presentation/sectionGrouping.ts')
  const deferred = { inspection_policies: 3, intrusion_policies: 2, dns_policies: 1, identity_policies: 0,
    archived_ha_evidence: 1, system_settings: 4, archived_vpn_evidence: 3, unresolved_references: 12 }
  for (const canonical of [{}, { intrusion_policies: [{ name: 'one' }, { name: 'two' }] }]) {
    const groups = reportSections({ system_settings: [] }, canonical, 'cisco_ftd', deferred)
    assert.deepEqual(Object.fromEntries(groups.map(g => [g.label, g.totalRows])), {
      'Security Profiles': 3, 'System & Logs': 5, VPN: 3, 'Diagnostics & Coverage': 12,
    })
    const profiles = groups.find(group => group.label === 'Security Profiles')
    assert.deepEqual(profiles.subsections.map(item => item.key), ['intrusion_policies', 'dns_policies'])
    assert.equal(profiles.rows.length, canonical.intrusion_policies?.length || 0)
  }
})

test('FTD deferred rows render in the shared table with matching group counts', async () => {
  const { SourceRowsTable } = await vite.load('/src/features/report/SourceRowsTable.tsx')
  const { reportSections } = await vite.load('/src/features/report/presentation/sectionGrouping.ts')
  const { defaultColumns } = await vite.load('/src/features/report/presentation/columns.ts')
  const deferred = { intrusion_policies: 2, dns_policies: 1, security_intelligence: 3 }
  const loaded = {}
  for (const [key, count] of Object.entries(deferred)) {
    loaded[key] = Array.from({ length: count }, (_, index) => ({
      name: key + '-' + index, source_plane: 'fmc-backup', details: { mode: index },
    }))
    const [group] = reportSections({}, loaded, 'cisco_ftd', deferred)
    assert.equal(group.totalRows, 6)
    const rows = group.subsections.find(section => section.key === key).rows
    const html = renderToStaticMarkup(createElement(SourceRowsTable, {
      rows, columns: defaultColumns(rows, key, 'cisco_ftd'), selected: null, hasSource: true,
      totalCount: count, topology: false, subsection: key, onSelect() {},
    }))
    for (const row of rows) assert.ok(html.includes(row.name))
    assert.equal((html.match(/<tbody[^>]*>[\s\S]*?<\/tbody>/)?.[0].match(/<tr\b/g) ?? []).length, count)
  }
})


test('FMC backup tables and CSV retain complete safe selector and coverage evidence', async () => {
  const { defaultColumns } = await vite.load('/src/features/report/presentation/columns.ts')
  const { csvCell, csvEscape } = await vite.load('/src/features/report/reportCsv.ts')
  const row = { source_plane: 'fmc-backup-lina', members: ['A', 'B', 'C', { name: 'D', password: 'private' }],
    name: '=formula', source_port: 'eq 80', destination_port: 'range 443 445' }
  assert.equal(csvCell(row, 'members'), csvEscape(JSON.stringify(['A', 'B', 'C', { name: 'D' }])))
  assert.equal(csvCell(row, 'name'), "'=formula")
  // Every vendor uses the same lossless, secret-safe CSV representation.
  assert.equal(csvCell({ members: row.members }, 'members'), csvEscape(JSON.stringify(['A', 'B', 'C', { name: 'D' }])))
  assert.equal(csvCell({ members: [{ name: 'D', uid: 'id-1', password: 'secret' }] }, 'members'),
    csvEscape(JSON.stringify([{ name: 'D', uid: 'id-1' }])))
  const services = defaultColumns([row], 'services', 'cisco_ftd')
  assert.ok(services.includes('source_port') && services.includes('destination_port'))
  const coverage = defaultColumns([{ name: 'FirewallRule.disabled', target: 'enabled', status: 'Extracted',
    verification: 'Direct mapping', count: 1, source_plane: 'fmc-backup' }], 'fmc_coverage', 'cisco_ftd')
  assert.ok(coverage.includes('target') && coverage.includes('verification'))
})


test('FMC policy evidence stays in details rather than the column chooser', async () => {
  const { defaultColumns, rowColumns } = await vite.load('/src/features/report/presentation/columns.ts')
  const fields = { native_rule_id: 0, acl_status: 'ID_CANDIDATE', acl_evidence: { lines: [3] } }
  const rows = [{ name: 'example', position: 1, ...fields }]
  const selected = defaultColumns(rows, 'policies', 'cisco_ftd')
  assert.ok(!selected.includes('acl_status'))
  assert.ok(rowColumns(rows, 'policies', 'cisco_ftd').includes('acl_status'))
  for (const key of ['native_rule_id', 'acl_evidence']) {
    assert.ok(!selected.includes(key))
    assert.ok(!rowColumns(rows, 'policies', 'cisco_ftd').includes(key))
  }
  const addresses = [{ name: 'example', fqdn_evidence: 'NATIVE_ONLY' }]
  assert.deepEqual(defaultColumns(addresses, 'addresses', 'cisco_ftd'), ['name'])
  assert.ok(rowColumns(addresses, 'addresses', 'cisco_ftd').includes('fqdn_evidence'))
})

test('FMC categories retain unknown sections and are limited to backup reports', async () => {
  const { fmcCategoryMapping, navigationGroups } = await vite.load('/src/features/report/securityProfiles/categories.ts')
  const mapping = fmcCategoryMapping('Security Profiles', 'cisco_ftd', 'fmc-backup-session-v1')
  assert.equal(fmcCategoryMapping('Security Profiles', 'cisco_ftd', 'fmc-rest-bundle'), undefined)
  assert.equal(fmcCategoryMapping('Security Profiles', 'fortigate', 'fmc-backup-session-v1'), undefined)
  const groups = navigationGroups(['security_intelligence', 'intrusion_policies', 'unmapped'], {}, mapping)
  assert.deepEqual(groups.map(g => g.label), ['Inspection', 'Security Intelligence', 'Other'])
  assert.equal(groups[0].target, 'intrusion_policies')
})


test('column chooser keeps populated optional values and stable contextual labels', async () => {
  const { rowColumns, tableColumnLabel, fieldLabel } = await vite.load('/src/features/report/presentation/columns.ts')
  const rows = [{ name: 'first', position: 1, enabled: false, log_begin: false, native_rule_id: 0,
    realm_users: [], urls: {}, comments: ' ', source_interfaces: ['inside'] },
    { name: 'second', position: 2, comments: 'review', log_end: 0 }]
  const columns = rowColumns(rows, 'policies', 'cisco_ftd')
  for (const key of ['enabled', 'log_begin', 'log_end', 'comments']) assert.ok(columns.includes(key))
  for (const key of ['native_rule_id', 'realm_users', 'urls']) assert.ok(!columns.includes(key))
  assert.equal(tableColumnLabel('source_interfaces', 'policies', 'cisco_ftd'), 'Source Zones')
  assert.equal(fieldLabel('native_rule_id'), 'Native Rule ID')
  assert.equal(fieldLabel('acl_status'), 'ACL Status')
  assert.equal(fieldLabel('url_categories'), 'URL Categories')
})


test('FMC Overview uses archived identity, DNS and logical WAN/default-route evidence', async () => {
  const { systemOverviewItems, extendedSystemOverviewItems } = await vite.load('/src/features/report/presentation/systemOverview.ts')
  const data = {
    vendor: 'cisco_ftd', source_plane: 'fmc-backup', source_version: 'FMC version',
    source_metadata: {
      device_identity_evidence: { serial_number: 'archived-serial', firmware: '7.4.2', model: 'FTD', management_ip: '10.1.1.1' },
      lina_dns_groups: { DefaultDNS: ['10.0.0.53', '10.0.0.54'], Custom: ['10.0.0.55'] },
    },
    sections: { interfaces: [
      { name: 'Ethernet1/1', nameif: 'Internet_Zone', ip: ['198.51.100.2/24', 'standby:198.51.100.3'], status: 'PARTIAL' },
      { name: 'Ethernet1/2', nameif: 'transit', ip: ['10.0.0.1/24'] },
    ], routes: [{ destination: '0.0.0.0/0', interface: 'transit' }] },
  }
  const items = Object.fromEntries(extendedSystemOverviewItems(data).map(item => [item.label, item.value]))
  assert.equal(items['WAN IP / Netmask'], '198.51.100.2/24')
  assert.equal(items['Primary DNS'], '10.0.0.53')
  assert.equal(items['Serial Number'], 'archived-serial')
  assert.equal(items['Firmware Version'], '7.4.2')
  assert.equal(items['Management IP'], '10.1.1.1')
  const fallback = structuredClone(data)
  fallback.sections.interfaces.shift()
  fallback.source_metadata.lina_dns_groups = { Custom: ['10.0.0.55'], Other: ['10.0.0.56'] }
  const summary = systemOverviewItems(fallback)
  assert.equal(summary[1].label, 'Default-route Interface IP')
  assert.equal(summary[1].value, '10.0.0.1/24')
  assert.equal(summary[2].label, 'DNS Server Groups')
  delete fallback.source_metadata.device_identity_evidence.firmware
  assert.equal(systemOverviewItems(fallback)[4].value, null)
})

test('FMC VPN table defaults show endpoints and retain structured endpoint evidence in details', async () => {
  const { rowColumns, defaultColumns, tableColumnLabel, detailGroups } = await vite.load('/src/features/report/presentation/columns.ts')
  const row = { name: 'VPN', kind: 'Site-to-site', peer: 'Local, Remote', endpoints: ['Local', 'Remote'],
    endpoint_details: [{ name: 'Local', policies: [] }, { name: 'Remote', policies: [] }], parent_policy_name: null }
  assert.deepEqual(defaultColumns([row], 'vpn_tunnels', 'cisco_ftd'), ['name', 'kind', 'endpoints'])
  assert.ok(!rowColumns([row], 'vpn_tunnels', 'cisco_ftd').includes('endpoint_details'))
  assert.ok(detailGroups(row, 'vpn_tunnels', 'cisco_ftd').some(group => group.fields.some(([key]) => key === 'endpoint_details')))
  assert.equal(tableColumnLabel('kind', 'vpn_tunnels', 'cisco_ftd'), 'VPN Type')
})


test('FMC topology uses shared expandable rows for reference-only parents', async () => {
  const { interfaceTopologyRows, interfaceTopologyViewRows } = await vite.load('/src/features/report/presentation/topology.ts')
  const { SourceRowsTable } = await vite.load('/src/features/report/SourceRowsTable.tsx')
  const parent = { name: 'Ethernet1/1', kind: 'Parent reference', status: 'Referenced only', object_family: 'interface-reference',
    topology_id: 'parent', topology_depth: 0, topology_child_count: 2 }
  const children = [97, 151].map(vlan => ({ name: 'Ethernet1/1.' + vlan, kind: 'subinterface',
    parent: 'Ethernet1/1', vlan_id: vlan, topology_id: 'child-' + vlan, topology_parent_id: 'parent',
    topology_depth: 1, topology_child_count: 0 }))
  const rows = interfaceTopologyRows(children, [...children, parent])
  const view = interfaceTopologyViewRows(rows, rows, { searching: false, collapsedIds: new Set() })
  assert.deepEqual(view.map(row => row.name), ['Ethernet1/1', 'Ethernet1/1.97', 'Ethernet1/1.151'])
  assert.equal(interfaceTopologyViewRows(rows, rows, { searching: false, collapsedIds: new Set(['parent']) }).length, 1)
  const html = renderToStaticMarkup(createElement(SourceRowsTable, {
    rows: view, columns: ['name', 'kind', 'parent', 'status'], selected: null, hasSource: true,
    topology: true, subsection: 'interface_topology', vendor: 'cisco_ftd', onSelect() {},
  }))
  assert.match(html, /Collapse Ethernet1\/1; 2 direct children/)
  assert.match(html, /Referenced only/)
  assert.ok(html.includes('Ethernet1/1.97'))
  assert.ok(html.includes('Ethernet1/1.151'))
})

test('FMC canonical sidebar counts exclude derived views, generated objects, and evidence rows', async () => {
  const { reportSections, reportSectionRowCount } = await vite.load('/src/features/report/presentation/sectionGrouping.ts')
  const groups = reportSections({
    policies: [{ name: 'r1' }, { name: 'r2' }],
    nat: [{ name: 'n1' }],
    access_control_policies: [{ name: 'acp1' }],
    addresses: [{ name: 'a1' }, { name: 'a2' }, { name: 'a3' }],
    generated_objects: [{ name: 'g1' }, { name: 'g2' }],
    interfaces: [{ name: 'i1' }],
    interface_topology: [{ name: 't1' }, { name: 't2' }],
    routes: [{ destination: '0.0.0.0/0' }, { destination: '10.0.0.0/8' }, { destination: '10.1.0.0/16' }, { destination: '10.2.0.0/16' }],
  }, {}, 'cisco_ftd')
  const countOf = label => reportSectionRowCount(groups.find(g => g.label === label), 'cisco_ftd')
  assert.equal(countOf('Policies & NAT'), 3)
  assert.equal(countOf('Objects'), 3)
  assert.equal(countOf('Interfaces & Network'), 5)
  // Non-FMC vendors keep their existing Interfaces & Network count behavior.
  const fgGroups = reportSections({ interfaces: [{ name: 'port1' }], routes: [{ destination: '0.0.0.0/0' }, { destination: '10.0.0.0/8' }] }, {}, 'fortigate')
  assert.equal(reportSectionRowCount(fgGroups.find(g => g.label === 'Interfaces & Network'), 'fortigate'), 1)
})

test('FMC VPN and native policy tabs expose dedicated columns instead of raw details dumps', async () => {
  const { CISCO_FTD_COLUMNS } = await vite.load('/src/features/report/schemas/columns.ts')
  for (const key of [
    'ra_vpn_connection_profiles',
    'ra_vpn_policies',
    'group_policies',
    'address_pools',
    'ike_policies',
    'ipsec_proposals',
    'vpn_policy_settings',
    'security_zones',
    'rule_classifications',
    'url_objects',
    'security_intelligence',
  ]) {
    assert.ok(Array.isArray(CISCO_FTD_COLUMNS[key]), `Missing CISCO_FTD_COLUMNS for ${key}`)
    assert.ok(!CISCO_FTD_COLUMNS[key].includes('details'), `${key} should not default to raw details column`)
  }
  assert.ok(CISCO_FTD_COLUMNS.ra_vpn_connection_profiles.includes('default_group_policy'))
  assert.ok(CISCO_FTD_COLUMNS.ra_vpn_connection_profiles.includes('address_pools'))
  assert.ok(CISCO_FTD_COLUMNS.address_pools.includes('start_address'))
  assert.ok(CISCO_FTD_COLUMNS.address_pools.includes('end_address'))
  assert.ok(CISCO_FTD_COLUMNS.group_policies.includes('protocols'))
  assert.ok(CISCO_FTD_COLUMNS.group_policies.includes('dns_servers'))
})
