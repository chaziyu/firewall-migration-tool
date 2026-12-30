import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as presentation from '../../../src/features/report/reportPresentation.ts'
import { createHookHarness, createSharedVite, loadCjs, loadSourceReport, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('topology CSV keeps identity and relationship columns when the user hides them', () => {
  const rows = [{
    topology_id: 'interface:0', name: 'agg-a', vdom: 'root', parent: null,
    hierarchy_parent: null, relationship_type: 'aggregate', aggregate: 'agg-a',
    members: ['port1', 'port2'], physical_interfaces: ['port1', 'port2'], topology_path: ['agg-a'],
  }]
  const columns = presentation.csvColumnsForRows(['name', 'ip'], rows)
  for (const key of ['topology_id', 'name', 'vdom', 'parent', 'hierarchy_parent', 'relationship_type', 'aggregate', 'members', 'physical_interfaces', 'topology_path']) {
    assert.ok(columns.includes(key), `missing required CSV column ${key}`)
  }
  assert.deepEqual(presentation.csvColumnsForRows(['name', 'ip'], [{ name: 'x', ip: '1.2.3.4' }]), ['name', 'ip'])

  const switchPort = [{
    topology_identity: 'managed-switch-port:["root","sw-a","port1"]',
    switch_id: 'sw-a', port_name: 'port1', vdom: 'root',
    trunk_members: [], trunk_member_of: [], vlan_relationships: [],
    mclag_peer_ids: [], relationship_issues: [],
  }]
  const switchPortColumns = presentation.csvColumnsForRows(['port_name'], switchPort)
  for (const key of ['topology_identity', 'switch_id', 'port_name', 'vdom', 'trunk_members', 'trunk_member_of', 'vlan_relationships', 'mclag_peer_ids', 'relationship_issues']) {
    assert.ok(switchPortColumns.includes(key), `missing required switch-port CSV column ${key}`)
  }

  const switchEdges = [{
    source_id: 'switch-port-a', relationship_type: 'mclag_peer', target_id: 'switch-port-b',
    resolution: 'Resolved', evidence: 'explicit configuration', operational_status: 'Unknown', vdom: 'root',
  }]
  const edgeColumns = presentation.csvColumnsForRows(['relationship_type'], switchEdges)
  for (const key of ['source_id', 'relationship_type', 'target_id', 'resolution', 'evidence', 'operational_status', 'vdom']) {
    assert.ok(edgeColumns.includes(key), `missing required relationship CSV column ${key}`)
  }
})

test('CSV export neutralizes formula prefixes and report helpers keep sensitive values out of search', async () => {
  const { csvEscape } = await import('../../../src/features/report/reportCsv.ts')
  assert.equal(csvEscape('=CMD()'), "'=CMD()")
  assert.equal(csvEscape('+1+1'), "'+1+1")
  assert.equal(csvEscape('@SUM(A1)'), "'@SUM(A1)")
  assert.equal(presentation.inventoryCellTone('action', 'trust', 'policies'), 'allow')
  assert.equal(presentation.reportSearchText({ label: 'safe', password: 'secret-value' }).includes('secret-value'), false)
  const rawSections = [{ name: 'rule-1' }]
  const first = presentation.reportSections({ policies: rawSections })
  const second = presentation.reportSections({ policies: rawSections })
  assert.equal(first[0].subsections[0].rows, second[0].subsections[0].rows)
})

test('PAN-OS details use logical groups and omit sensitive fields', () => {
  for (const [subsection, row, expectedGroup] of [
    ['policies', { name: 'allow-web', source_addresses: ['any'], password: 'hidden' }, 'Source'],
    ['nat', { name: 'snat', source_addresses: ['inside'], source_translation: 'dynamic-ip' }, 'Match Criteria'],
    ['ike_gateways', { name: 'peer', peer_address: '192.0.2.1', pre_shared_key: 'hidden' }, 'IKE Gateway'],
    ['interface_topology', { name: 'ethernet1/1', ip: '192.0.2.1/24' }, 'Addressing & Layer 2/3'],
  ]) {
    const groups = presentation.detailGroups(row, subsection, 'palo_alto')
    assert.equal(groups.some((group) => group.title === expectedGroup), true)
    assert.equal(groups.flatMap((group) => group.fields).some(([key]) => key.includes('password') || key.includes('pre_shared_key')), false)
  }
})

test('PAN-OS interface details expose NDP, LLDP and upstream NAT settings', () => {
  const groups = presentation.detailGroups({ name: 'ethernet1/1', ndp_proxy_enabled: 'no', lldp_enable: 'yes', upstream_nat_static_ip: '192.0.2.10' }, 'interface_topology', 'palo_alto')
  const fields = groups.flatMap((group) => group.fields.map(([key]) => key))
  assert.ok(fields.includes('ndp_proxy_enabled'))
  assert.ok(fields.includes('lldp_enable'))
  assert.ok(fields.includes('upstream_nat_static_ip'))
})

test('ASA IPsec profiles appear in the VPN report group as source rows', () => {
  const profiles = [{ name: 'profile-a', sa_lifetime_kilobytes: 'unlimited' }]
  const vpn = presentation.reportSections({ ipsec_profiles: profiles })
  assert.equal(vpn.length, 1)
  assert.equal(vpn[0].label, 'VPN')
  assert.equal(vpn[0].subsections[0].key, 'ipsec_profiles')
  assert.deepEqual(vpn[0].subsections[0].rows[0], {
    name: 'profile-a', sa_lifetime_kilobytes: 'unlimited', 'Source section': 'ipsec_profiles',
  })
})

test('topology rows render without load-more truncation, reset on filters, and keep full inspector values', () => {
  const { hooks, resetCursor, isPending, clearPending } = createHookHarness()
  const exports = loadSourceReport(hooks, { overrides: { './ReportDetails': { ReportDetails: 'ReportDetails' } } })
  const rows = Array.from({ length: 450 }, (_, index) => ({ name: `port-${index}`, vdom: index % 2 ? 'branch' : 'root', ip: Array.from({ length: 12 }, (_, i) => `192.0.${index % 256}.${i}/24`), enabled: false, metric: 0 }))
  const data = { vendor: 'fortigate', sections: { interface_topology: rows } }
  const beforeData = structuredClone(data)
  let activeSection = 'Overview'
  function render() {
    let tree
    let attempts = 0
    do {
      assert.ok(++attempts < 25, 'Report entered a render loop')
      clearPending()
      resetCursor()
      tree = exports.SourceReport({
        data,
        activeSection,
        onSectionChange(next) { activeSection = next },
        excelProfile: 'fast',
        onExcelProfileChange() {},
        exporting: false,
        exportStatus: '',
        onExport() {},
      })
    } while (isPending())
    return nodes(tree)
  }
  let tree = render()
  activeSection = 'Interfaces & Network'
  tree = render()
  const table = () => tree.find((node) => node.type?.name === 'SourceRowsTable')
  assert.equal(table().props.rows.length, 450)
  assert.equal(tree.some((node) => node.props.children === 'Load more rows'), false)
  const first = table().props.rows[0]
  table().props.onSelect(first)
  tree = render()
  const inspector = tree.find((node) => node.type === 'ReportDetails')
  assert.deepEqual(inspector.props.row.ip, rows[0].ip)
  assert.equal(inspector.props.row.enabled, false)
  assert.equal(inspector.props.row.metric, 0)
  inspector.props.next()
  tree = render()
  assert.equal(tree.find((node) => node.type === 'ReportDetails').props.row.name, 'port-1')
  tree.find((node) => node.props['aria-label'] === 'Filter report scope').props.onChange({ target: { value: 'branch' } })
  tree = render()
  assert.equal(table().props.rows.length, 225)
  assert.ok(table().props.rows.every((row) => row.vdom === 'branch'))
  tree.find((node) => node.props.type === 'search').props.onChange({ target: { value: 'port-449' } })
  tree = render()
  assert.equal(table().props.rows.length, 1)
  assert.equal(tree.some((node) => node.props.children === 'Load more rows'), false)
  assert.deepEqual(data, beforeData)
})

test('PAN-OS topology retains individual hierarchy controls without bulk action', () => {
  const harness = createHookHarness()
  const app = loadSourceReport(harness.hooks, { overrides: { './ReportDetails': { ReportDetails: 'ReportDetails' } } })
  const data = { vendor: 'palo_alto', sections: { interface_topology: [
    { name: 'ae1', scope: 'device:fw', object_family: 'interface', kind: 'aggregate', topology_id: 'ae1', topology_parent_id: null, topology_child_count: 1, topology_depth: 0 },
    { name: 'ethernet1/1', scope: 'device:fw', object_family: 'interface', kind: 'physical', topology_id: 'port1', topology_parent_id: 'ae1', topology_child_count: 0, topology_depth: 1 },
  ] } }
  let activeSection = 'Overview'
  function render() {
    let tree
    for (let attempt = 0; attempt < 8; attempt++) {
      harness.resetCursor()
      tree = nodes(app.SourceReport({ data, activeSection, onSectionChange(next) { activeSection = next }, exportStatus: '' }))
      harness.flushEffects()
    }
    return tree
  }
  activeSection = 'Interfaces & Network'
  let tree = render()
  const table = () => tree.find((node) => node.type?.name === 'SourceRowsTable')
  assert.equal(table().props.topology, true)
  assert.ok(!tree.some(node => node.props['aria-label'] === 'Topology view' || node.props.ariaLabel === 'Topology view'))
  assert.deepEqual(table().props.rows.map((row) => row.topology_id), ['ae1', 'port1'])
  assert.ok(table().props.rows.every((row) => Number.isInteger(row.topology_depth)))
  assert.equal(tree.some(node => ['Collapse All', 'Expand All'].includes(node.props.children)), false)
  table().props.onToggleTopology('ae1')
  tree = render()
  assert.deepEqual(table().props.rows.map((row) => row.topology_id), ['ae1'])
  table().props.onToggleTopology('ae1')
  tree = render()
  assert.deepEqual(table().props.rows.map((row) => row.topology_id), ['ae1', 'port1'])
})

test('administrator remote groups navigate to the exact VDOM row and reset destination filters', () => {
  const harness = createHookHarness()
  const exports = loadSourceReport(harness.hooks, { overrides: { './ReportDetails': { ReportDetails: 'ReportDetails' } } })
  const admin = { name: 'global-admin', vdom: null, remote_group: 'operators', remote_group_status: 'resolved', remote_group_resolved_name: 'operators', remote_group_resolved_vdom: 'branch' }
  const rootGroup = { name: 'operators', vdom: 'root' }
  const branchGroup = { name: 'operators', vdom: 'branch' }
  const data = { vendor: 'fortigate', sections: { administrators: [admin], user_groups: [rootGroup, branchGroup] } }
  let activeSection = 'Users & Auth'
  function render() {
    let tree
    for (let attempt = 0; attempt < 8; attempt++) {
      harness.resetCursor()
      tree = nodes(exports.SourceReport({ data, activeSection, onSectionChange(next) { activeSection = next }, exportStatus: '' }))
      harness.flushEffects()
    }
    return tree
  }
  let tree = render()
  tree.find((node) => node.props.id === 'subsection-tab-user_groups')?.props.onClick()
  tree = render()
  tree.find((node) => node.props['aria-label'] === 'Filter report scope')?.props.onChange({ target: { value: 'root' } })
  tree = render()
  tree.find((node) => node.type === 'input' && node.props.type === 'search')?.props.onChange({ target: { value: 'no matching group' } })
  tree = render()
  assert.equal(tree.find((node) => node.type?.name === 'SourceRowsTable').props.rows.length, 0)
  tree.find((node) => node.props['aria-label'] === 'Filter report scope')?.props.onChange({ target: { value: '' } })
  tree = render()
  tree.find((node) => node.props.id === 'subsection-tab-administrators')?.props.onClick()
  tree = render()
  const table = () => tree.find((node) => node.type?.name === 'SourceRowsTable')
  assert.equal(table().props.rows[0].name, 'global-admin')
  table().props.onSelect(table().props.rows[0])
  tree = render()
  let details = tree.find((node) => node.type === 'ReportDetails')
  assert.equal(details.props.target.label, 'User group')
  assert.equal(typeof details.props.onNavigate, 'function')
  details.props.onNavigate()
  tree = render()
  details = tree.find((node) => node.type === 'ReportDetails')
  assert.equal(activeSection, 'Users & Auth')
  assert.equal(details.props.subsection, 'user_groups')
  assert.equal(details.props.row.vdom, 'branch')
  assert.equal(details.props.row.name, 'operators')

  const older = { name: 'old-preview', vdom: 'root', remote_group: 'operators' }
  const missing = { name: 'missing-admin', vdom: 'root', remote_group: 'absent', remote_group_status: 'missing', review: 'Missing from source' }
  const olderHarness = createHookHarness()
  const olderExports = loadSourceReport(olderHarness.hooks, { overrides: { './ReportDetails': { ReportDetails: 'ReportDetails' } } })
  const olderData = { vendor: 'fortigate', sections: { administrators: [older], user_groups: [rootGroup, branchGroup] } }
  let olderTree
  for (let attempt = 0; attempt < 8; attempt++) {
    olderHarness.resetCursor()
    olderTree = nodes(olderExports.SourceReport({ data: olderData, activeSection: 'Users & Auth', exportStatus: '' }))
    olderHarness.flushEffects()
  }
  olderTree.find((node) => node.props.id === 'subsection-tab-administrators')?.props.onClick()
  for (let attempt = 0; attempt < 8; attempt++) {
    olderHarness.resetCursor()
    olderTree = nodes(olderExports.SourceReport({ data: olderData, activeSection: 'Users & Auth', exportStatus: '' }))
    olderHarness.flushEffects()
  }
  olderTree.find((node) => node.type?.name === 'SourceRowsTable').props.onSelect(olderTree.find((node) => node.type?.name === 'SourceRowsTable').props.rows[0])
  for (let attempt = 0; attempt < 8; attempt++) {
    olderHarness.resetCursor()
    olderTree = nodes(olderExports.SourceReport({ data: olderData, activeSection: 'Users & Auth', exportStatus: '' }))
    olderHarness.flushEffects()
  }
  details = olderTree.find((node) => node.type === 'ReportDetails')
  assert.equal(details.props.target, undefined)
  assert.equal(details.props.onNavigate, undefined)
  olderData.sections = { ...olderData.sections, administrators: [missing] }
  for (let attempt = 0; attempt < 8; attempt++) {
    olderHarness.resetCursor()
    olderTree = nodes(olderExports.SourceReport({ data: olderData, activeSection: 'Users & Auth', exportStatus: '' }))
    olderHarness.flushEffects()
  }
  olderTree.find((node) => node.type?.name === 'SourceRowsTable').props.onSelect(olderTree.find((node) => node.type?.name === 'SourceRowsTable').props.rows[0])
  for (let attempt = 0; attempt < 8; attempt++) {
    olderHarness.resetCursor()
    olderTree = nodes(olderExports.SourceReport({ data: olderData, activeSection: 'Users & Auth', exportStatus: '' }))
    olderHarness.flushEffects()
  }
  details = olderTree.find((node) => node.type === 'ReportDetails')
  assert.equal(details.props.row.remote_group_status, 'missing')
  assert.equal(details.props.target, undefined)
})

test('report table observes its viewport and keeps row details', () => {
  const originalWindow = globalThis.window
  const originalObserver = globalThis.ResizeObserver
  const listeners = []
  let observerCreated = false
  let selected
  const table = { closest: () => ({}), getBoundingClientRect: () => ({ top: 320 }) }
  globalThis.window = { addEventListener: (name) => listeners.push(name), removeEventListener() {} }
  globalThis.ResizeObserver = class {
    constructor() { observerCreated = true }
    observe() {}
    disconnect() {}
  }
  try {
    const hooks = { useRef: (initial) => ({ current: initial ?? table }), useState: (initial) => [typeof initial === 'function' ? initial() : initial, () => {}], useMemo: (factory) => factory(), useCallback: fn => fn, useEffect: (callback) => callback() }
    const exports = loadSourceReport(hooks, { extraExports: ['SourceRowsTable'] })
    const wrapper = exports.SourceRowsTable({ rows: [{ name: 'port1' }], columns: ['name'], onSelect(row) { selected = row } })
    const tree = typeof wrapper.type === 'function' ? wrapper.type(wrapper.props) : wrapper
    const rendered = nodes(tree)
    const tableWrap = rendered.find((node) => String(node.props?.className ?? '').includes('report-table-wrap'))
    assert.equal(tableWrap.props.role, 'region')
    assert.equal(tableWrap.props.tabIndex, 0)
    assert.equal(tableWrap.props.style, undefined)
    assert.deepEqual(listeners, [], 'Table height does not listen for page scroll or resize')
    assert.equal(observerCreated, true, 'Table height tracks container resizing')
    const tableEl = rendered.find((node) => node.type === 'table')
    assert.equal(tableEl.props.style['--data-row-height'], undefined, 'Row height is owned by CSS tokens rather than duplicated inline')
    assert.equal(tableEl.props.style.width, '100%', 'Table stretches to fill container width when sidebar hides')
    assert.ok(String(tableEl.props.style.minWidth || '').endsWith('px'), 'Table keeps minWidth for horizontal scroll')
    const cols = rendered.filter((node) => node.type === 'col')
    assert.ok(cols.every((c) => String(c.props.style?.width || '').endsWith('%')), 'Columns scale proportionally')
    const identityCell = rendered.find((node) => String(node.props?.className ?? '').includes('report-identity') && node.type === 'td')
    const identityBtn = nodes(identityCell).find((node) => node.type === 'button')
    identityBtn.props.onClick()
    assert.equal(selected.name, 'port1', 'Clicking the primary identity cell selects the row')

    const css = readFileSync(new URL('../../../src/components/common/DataTable.module.css', import.meta.url), 'utf8')
    const tableRule = css.match(/\.wrap\s*\{([^}]*)\}/)?.[1] ?? ''
    assert.match(tableRule, /height:\s*auto/)
    assert.doesNotMatch(tableRule, /max-height:.*(?:vh|px)/)
    assert.match(tableRule, /overflow-x:\s*auto/)
    assert.equal(tableWrap.props['data-workspace-viewport'], 'fill')
    assert.match(css, /\.table th\s*\{[^}]*position:\s*sticky/)
    const shell = readFileSync(new URL('../../../src/components/layout/AppLayout.module.css', import.meta.url), 'utf8')
    assert.match(shell, /\[data-workspace-viewport\][^{]*\{[^}]*min-block-size: 0/)
    assert.match(shell, /:has\(> \.app-content \[data-workspace-viewport\][^{]*\{[^}]*overflow: clip/)
  } finally {
    globalThis.window = originalWindow
    globalThis.ResizeObserver = originalObserver
  }
})

test('topology disclosure and identity selection are sibling controls', () => {
  const harness = createHookHarness()
  const exports = loadSourceReport(harness.hooks, { extraExports: ['SourceRowsTable'] })
  const rows = [
    { name: 'ae1', topology_id: 'ae1', topology_parent_id: null, topology_child_count: 1, topology_depth: 0 },
    { name: 'port1', topology_id: 'port1', topology_parent_id: 'ae1', topology_child_count: 0, topology_depth: 1 },
  ]
  const selected = []
  const toggled = []
  const wrapper = exports.SourceRowsTable({
    rows, columns: ['name'], selected: null, hasSource: true, topology: true,
    onSelect: (row) => selected.push(row), onToggleTopology: (id) => toggled.push(id),
  })
  const tree = nodes(typeof wrapper.type === 'function' ? wrapper.type(wrapper.props) : wrapper)
  const buttons = tree.filter((node) => node.type === 'button')
  assert.equal(buttons.filter((node) => node.props.className === 'topology-expand-toggle').length, 1)
  assert.equal(buttons.filter((node) => String(node.props.className).split(' ').includes('topology-secondary-cell')).length, 2)
  assert.ok(buttons.filter((node) => String(node.props.className).split(' ').includes('topology-secondary-cell')).every(node => String(node.props.className).split(' ').includes('wrapCell')))
  const css = readFileSync(new URL('../../../src/features/report/SourceReport.css', import.meta.url), 'utf8')
  assert.doesNotMatch(css.match(/\.source-report \.topology-secondary-cell\s*\{[^}]*\}/)?.[0] ?? '', /white-space:\s*nowrap|line-clamp/)
  for (const button of buttons) assert.equal(nodes(button.props.children).some((node) => node.type === 'button'), false)
  buttons.find((node) => node.props.className === 'topology-expand-toggle').props.onClick({ stopPropagation() {} })
  buttons.find((node) => String(node.props.className).split(' ').includes('topology-secondary-cell')).props.onClick({ stopPropagation() {} })
  assert.deepEqual(toggled, ['ae1'])
  assert.equal(selected.length, 1)
  assert.equal(selected[0].name, 'ae1')
})

test('large report tables virtualize on initial mount before viewport measurement', () => {
  const hooks = {
    useRef: (initial) => ({ current: initial }),
    useState: (initial) => [typeof initial === 'function' ? initial() : initial, () => {}],
    useMemo: (factory) => factory(),
    useCallback: fn => fn,
    useEffect: () => {},
  }
  const exports = loadSourceReport(hooks, { extraExports: ['SourceRowsTable'] })
  const rows = Array.from({ length: 5209 }, (_, index) => ({ name: `addr-${index}`, vdom: 'root' }))
  const wrapper = exports.SourceRowsTable({ rows, columns: ['name', 'vdom'], selected: null, hasSource: true, topology: false, onSelect() {} })
  const tree = typeof wrapper.type === 'function' ? wrapper.type(wrapper.props) : wrapper
  const renderedRows = nodes(tree).filter((node) => node.type === 'tr' && !String(node.props.className ?? '').includes('report-virtual-spacer'))
  assert.ok(renderedRows.length > 1 && renderedRows.length < 50, `Expected bounded initial window, got ${renderedRows.length} rows`)
})

test('ordinary inventory uses the same remaining-height layout regardless of row count', () => {
  for (const count of [1, 11, 50, 51, 122]) {
    const harness = createHookHarness()
    const { SourceReport } = loadSourceReport(harness.hooks)
    const data = {
      vendor: 'fortigate',
      source_evidence: { source_name: 'synthetic.conf' },
      sections: {
        addresses: Array.from({ length: count }, (_, i) => ({
          name: 'host-' + i, address_kind: 'ip_host',
        })),
      },
    }
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection: 'Objects', exportStatus: '' }))
    const inventory = tree.find(node => node.props?.className?.split(' ').includes('report-inventory'))
    assert.ok(inventory, 'inventory for ' + count + ' rows')
    assert.ok(inventory.props.className.split(' ').includes('report-inventory-fill'), 'fixed layout for ' + count + ' rows')
    assert.equal(tree.find(node => node.type?.name === 'SourceRowsTable').props.rows.length, count)
  }
})

test('SD-WAN topology and table preserve unspecified, ambiguous and missing membership', async () => {
  const { buildZoneMemberRows, resolveSdwanMembership } = await vite.load('/src/features/report/presentation/sdwan.ts')
  const input = { vdom: 'root', zones: [{name:'internet'}, {name:'dup'}, {name:'dup'}], members: [
    {seq_num:1, interface:'wan1', zone:'internet'}, {seq_num:2, interface:'wan2'},
    {seq_num:3, interface:'wan3', zone:'dup'}, {seq_num:4, interface:'wan4', zone:'missing'},
  ] }
  assert.deepEqual(resolveSdwanMembership(input).memberships.map(m => [m.zoneIndex,m.status]), [[0,'Explicit'],[null,'Not reported'],[null,'Ambiguous'],[null,'Unresolved']])
  const rows = buildZoneMemberRows(input).filter(r => typeof r.seq === 'number')
  assert.equal(rows.length,4)
  assert.equal(rows[1].zone,'Not reported')
  assert.equal(rows[1].detailRow.resolved_zone,undefined)
  assert.equal(rows[2].membership,'Ambiguous')
  assert.equal(rows[3].membership,'Unresolved')
  assert.equal(resolveSdwanMembership({zones:[{name:'virtual-wan-link'}],members:[{interface:'wan1'}]}).memberships[0].zoneIndex,null)
  const defaults = { zones: [{name:'virtual-wan-link'}, {name:'overlay'}], members: [
    {seq_num:1, interface:'wan2', effective_zone:'virtual-wan-link', zone_resolution:'Default'},
    {seq_num:2, interface:'pppoe', effective_zone:'virtual-wan-link', zone_resolution:'Default'},
    {seq_num:3, interface:'tunnel', zone:'overlay', effective_zone:'overlay', zone_resolution:'Explicit'},
  ] }
  assert.deepEqual(resolveSdwanMembership(defaults).memberships.map(m => [m.zoneIndex,m.status]), [[0,'Default'],[0,'Default'],[1,'Explicit']])
  assert.equal(buildZoneMemberRows(defaults)[0].zone,'virtual-wan-link')
  assert.equal(defaults.members[0].zone,undefined)
})

test('SD-WAN SLA and rule labels resolve member IDs within their owning scope without changing source order', async () => {
  const { buildRuleRows, buildSlaRows } = await vite.load('/src/features/report/presentation/sdwan.ts')
  const entry = {
    vdom: 'root',
    members: [
      {seq_num:1, interface:'wan2'}, {seq_num:2, interface:'pppoe'},
      {seq_num:3, interface:'tunnel-a'}, {seq_num:4, interface:'tunnel-b'},
      {seq_num:5, interface:'duplicate-a'}, {seq_num:5, interface:'duplicate-b'},
      {seq_num:6},
    ],
    health_checks: [
      {name:'DNS', members:[2,1]}, {name:'Overlay', members:[4,3]},
      {name:'All'}, {name:'All explicit', members:[0]},
      {name:'Broken', members:[9,5,6]},
    ],
    services: [
      {id:1, priority_members:[2,1]}, {id:2, priority_zone:['overlay']},
      {id:3, priority_members:[4,3], priority_zone:['overlay']},
      {id:4}, {id:5, priority_members:[9,5]},
    ],
  }
  const before = structuredClone(entry)
  const sla = buildSlaRows(entry)
  assert.deepEqual(sla.map(r => r.members), [
    'pppoe (#2), wan2 (#1)', 'tunnel-b (#4), tunnel-a (#3)',
    'All', 'All', '#9 (unresolved), #5 (ambiguous), #6 (unresolved)',
  ])
  assert.deepEqual(sla[0].detailRow.members, [2,1])
  assert.deepEqual(sla[3].detailRow.members, [0])
  const rules = buildRuleRows(entry)
  assert.deepEqual(rules.map(r => r.members), [
    'pppoe (#2), wan2 (#1)', 'Zones: overlay',
    'tunnel-b (#4), tunnel-a (#3) | Zones: overlay', '—',
    '#9 (unresolved), #5 (ambiguous)',
  ])
  assert.deepEqual(rules[0].detailRow.priority_members, [2,1])
  assert.deepEqual(entry, before)
  assert.equal(buildSlaRows({
    vdom:'branch', members:[{seq_num:1, interface:'branch-wan'}],
    health_checks:[{members:[1,2]}],
  })[0].members, 'branch-wan (#1), #2 (unresolved)')
})

test('flow tables render bounded pages without virtual spacer rows', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const rows = Array.from({ length: 500 }, (_, index) => ({ name: 'flow-' + index }))
  const html = renderToStaticMarkup(createElement(DataTable, {
    rows, columns: [{ key: 'name', label: 'Name' }], rowKey: row => row.name,
    layout: 'flow', flowPageSize: 25, ariaLabel: 'Flow results', totalCount: rows.length,
  }))
  assert.match(html, /data-table-layout="flow"/)
  assert.doesNotMatch(html, /data-virtualized="true"|report-virtual-spacer/)
  assert.equal((html.match(/aria-rowindex="/g) ?? []).length, 26) // 25 data rows plus the header
  assert.ok(html.includes('flow-24'))
  assert.ok(!html.includes('flow-25'))
  assert.ok(html.includes('1–25 of 500 rows'))
  assert.ok(html.includes('Next'))
})


test('large primary inventory has a virtual scroll window instead of a pager', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const rows = Array.from({ length: 7759 }, (_, index) => ({ name: 'host-' + index }))
  const html = renderToStaticMarkup(createElement(DataTable, {
    rows, columns: [{ key: 'name', label: 'Name' }], rowKey: row => row.name,
    layout: 'fill', ariaLabel: 'Primary inventory', totalCount: rows.length,
  }))
  assert.match(html, /data-virtualized="true"/)
  assert.match(html, /report-virtual-spacer/)
  assert.doesNotMatch(html, /Previous|>Next<|Primary inventory pages/)
  assert.ok((html.match(/aria-rowindex="/g) ?? []).length < 50)
  assert.ok(html.includes('7,759 of 7,759 rows'))
})


test('FortiGate policy identifiers and decisions reuse the single-line table cells', () => {
  const harness = createHookHarness()
  const { SourceRowsTable } = loadSourceReport(harness.hooks, { extraExports: ['SourceRowsTable'] })
  const wrapper = SourceRowsTable({
    rows: [{ rule_order: 1, policy_id: 1470, name: 'Policy', source_addresses: ['LAN', 'VPN'],
      effective_action: 'accept', nat: 'enable', effective_status: 'enable' }],
    columns: ['rule_order', 'policy_id', 'name', 'source_addresses', 'effective_action', 'nat', 'effective_status'],
    vendor: 'fortigate', subsection: 'policies', selected: null, hasSource: true, topology: false, onSelect() {},
  })
  const columns = wrapper.props.columns
  for (const key of ['rule_order', 'policy_id', 'effective_action', 'nat', 'effective_status']) {
    assert.equal(columns.find(column => column.key === key).singleLine, true, key)
  }
  assert.equal(columns.find(column => column.key === 'source_addresses').singleLine, false)
  assert.ok(columns.find(column => column.key === 'policy_id').widthPx >= 72)
})


test('policy tables show ID and configured order and restore execution sequence after sorting', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const data = { vendor: 'fortigate', sections: { policies: [
    { policy_id: 28, rule_order: 3, name: 'Allow DNS', vdom: 'root' },
    { policy_id: 1470, rule_order: 1, name: 'Allow HTTPS', vdom: 'root' },
    { policy_id: 50, rule_order: 2, name: 'Allow VPN', vdom: 'root' },
  ] } }
  const render = () => {
    let tree
    let attempts = 0
    do {
      assert.ok(++attempts < 25)
      harness.clearPending()
      harness.resetCursor()
      tree = nodes(SourceReport({ data, activeSection: 'Policies & NAT', exportStatus: '' }))
    } while (harness.isPending())
    return tree
  }
  const table = tree => tree.find(node => node.type?.name === 'SourceRowsTable')
  const ids = tree => table(tree).props.rows.map(row => row.policy_id)
  const restore = tree => tree.find(node => node.type === 'button' && node.props.children === 'Policy order')
  let tree = render()
  assert.deepEqual(ids(tree), [1470, 50, 28])
  assert.deepEqual(table(tree).props.columns.slice(0, 2), ['policy_id', 'rule_order'])
  assert.deepEqual(table(tree).props.rows.map(row => row.rule_order), [1, 2, 3])
  assert.equal(restore(tree), undefined)
  table(tree).props.onSort('policy_id')
  tree = render()
  assert.deepEqual(ids(tree), [28, 50, 1470])
  assert.deepEqual(table(tree).props.rows.map(row => row.rule_order), [3, 2, 1])
  tree.find(node => node.props.type === 'search').props.onChange({ target: { value: 'Allow' } })
  tree = render()
  assert.ok(restore(tree))
  restore(tree).props.onClick()
  tree = render()
  assert.deepEqual(ids(tree), [1470, 50, 28])
  assert.equal(tree.find(node => node.props.type === 'search').props.value, 'Allow')
  assert.equal(restore(tree), undefined)
})


test('SD-WAN opens compact topology with shared connectors and retains other table tabs', async () => {
  const { SdwanView } = await vite.load('/src/features/report/SdwanView.tsx')
  const html = renderToStaticMarkup(createElement(SdwanView, { rows: [{
    vdom: 'root', zones: [{name:'internet'}], members: [
      {seq_num:1, interface:'wan1', zone:'internet'}, {seq_num:2, interface:'wan2', zone:'missing'}
    ], services:[{id:1, name:'Internet', priority_members:[1]}],
    health_checks:[{name:'DNS', members:[1], server:['192.0.2.53']}],
    topology_rows: [
      {id:'z', name:'internet', kind:'Zone', depth:0},
      {id:'m1', parent_id:'z', name:'wan1', kind:'Member', depth:1},
      {id:'m2', parent_id:'z', name:'wan2', kind:'Member', depth:1},
      {id:'p', parent_id:'z', name:'policy-a', kind:'Reference', relationship:'Policy consumers', depth:1},
    ],
  }], scope: '' }))
  assert.ok(html.includes('SD-WAN Topology'))
  assert.ok(html.includes('topology-connector'))
  assert.ok(!html.includes('topology-child-count'))
  assert.ok(html.includes('direct children'))
  assert.ok(!html.includes('Policy consumers'))
  assert.ok(!html.includes('policy-a'))
  assert.ok(!html.includes('Configured status'))
  assert.ok(html.includes('wan1'))
  assert.ok(html.includes('wan2'))
  assert.ok(html.includes('Performance SLA'))
  assert.ok(html.includes('References'))
  assert.ok(!html.includes('Highlight SD-WAN rule'))
  assert.ok(!html.includes('Configured SD-WAN topology'))
})


test('report export names are source and profile specific; structured CSV values retain complete sanitized evidence', async () => {
  const { reportExportName } = await import('../../../src/features/source/exportNames.ts')
  const { csvCell, csvEscape } = await import('../../../src/features/report/reportCsv.ts')
  assert.equal(reportExportName('C:/backup/FMC Backup.tar.gz', 'cisco_ftd', 'FULL', 'xlsx'), 'FMC_Backup_Cisco-FMC_FULL.xlsx')
  assert.equal(reportExportName(undefined, 'palo_alto', 'FAST', 'xlsx'), 'Configuration_PAN-OS_FAST.xlsx')
  assert.equal(reportExportName('edge.conf', 'fortigate', 'Config Findings', 'csv'), 'edge_FortiGate_Config_Findings.csv')
  const value = Array.from({ length: 12 }, (_, index) => 'member-' + index)
  assert.equal(csvCell({ members: value }, 'members'), csvEscape(JSON.stringify(value)))
  assert.equal(csvEscape('  =SUM(A1)'), "'  =SUM(A1)")
})


test('SD-WAN presents source order and separate load balancing without invented steering defaults', async () => {
  const { buildRuleRows, buildSlaRows, buildSlaTargetRows } = await vite.load('/src/features/report/presentation/sdwan.ts')
  const entry = { services: [{ id: 90, load_balance: 'enable' }, { id: 3, mode: 'priority' }],
    health_checks: [{ name: 'probe', sla: [{ id: 1, latency_threshold: 10 }, { id: 2, latency_threshold: 100 }] }] }
  const rules = buildRuleRows(entry)
  assert.deepEqual(rules.map(r => [r.source_order, r.id, r.criteria]), [[1, 90, '—'], [2, 3, 'Best Quality']])
  assert.equal(rules[0].load_balance, 'Enable')
  assert.equal(buildSlaRows(entry)[0].latency, '—')
  assert.deepEqual(buildSlaTargetRows(entry).map(r => r.latency), ['10', '100'])
})


test('SD-WAN topology keeps network connectivity rows only without mutating source rows', async () => {
  const { groupSdwanTopologyRows } = await vite.load('/src/features/report/presentation/sdwan.ts')
  const source = [
    { id:'zone', kind:'Zone', name:'internet', relationship:'1 member', depth:0 },
    { id:'member', parent_id:'zone', kind:'VLAN / PPPoE', name:'PPPoE_V500 (#1)', relationship:'Member', depth:1 },
    { id:'parent', parent_id:'member', kind:'Physical', name:'wan1', relationship:'Physical parent', depth:2 },
    { id:'policy', parent_id:'zone', kind:'Reference', relationship:'Policy consumers', depth:1 },
    { id:'rule', kind:'Rule', depth:0 },
    { id:'sla', kind:'Health check', depth:0 },
  ]
  const before = JSON.stringify(source)
  const rows = groupSdwanTopologyRows(source)
  assert.equal(JSON.stringify(source), before)
  assert.deepEqual(rows.map(row => [row.id, row.depth, row.child_count]), [
    ['zone', 0, 1],
    ['member', 1, 1],
    ['parent', 2, 0],
  ])
})

test('SD-WAN references use one compact toolbar and default to all relationships for the selected object', async () => {
  const { SdwanReferences } = await vite.load('/src/features/report/relationships/SdwanReferences.tsx')
  const html = renderToStaticMarkup(createElement(SdwanReferences, {
    initialFocus: 'wan2 (#1)',
    entry: {
      vdom: 'root',
      zones: [{ name: 'internet' }],
      members: [{ seq_num: 1, interface: 'wan2', effective_zone: 'internet', zone_resolution: 'Default' }],
      services: [{ id: 7, name: 'outbound', priority_members: [1] }],
      health_checks: [{ name: 'probe', members: [1] }],
    },
  }))
  assert.match(html, /sdwan-reference-toolbar/)
  assert.match(html, /data-toolbar-layout="inline"/)
  assert.match(html, /aria-label="Search references"/)
  assert.match(html, /<summary>wan2 #1<\/summary>/)
  assert.match(html, /aria-label="Find SD-WAN object"/)
  assert.match(html, /aria-label="Relationship category"/)
  assert.match(html, /All relationships/)
  assert.match(html, /Member of/)
  assert.match(html, /Used by rule/)
  assert.match(html, /Monitored by/)
  assert.match(html, /3 of 3 rows/)
  assert.doesNotMatch(html, /sdwan-ref-summary|sdwan-object-search|SD-WAN object type|>Open configuration<|>Configured associations only\.<|>Evidence<\/th>/)
  assert.match(html, /Export filtered references, including source evidence/)
})
