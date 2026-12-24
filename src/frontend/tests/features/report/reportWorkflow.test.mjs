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

test('Objects uses shared report tabs and compact multi-select address filters', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const data = { vendor: 'fortigate', source_evidence: { source_name: 'demo.conf' }, sections: {
    addresses: [{ name: 'host', address_kind: 'ip_host' }, { name: 'dns', address_kind: 'fqdn' }],
    services: [{ name: 'web' }],
  } }
  function render() {
    harness.resetCursor()
    return nodes(SourceReport({ data, activeSection: 'Objects', exportStatus: '' }))
  }
  const tree = render()
  const tabs = tree.find((node) => node.props['aria-label'] === 'Source subsections')
  assert.equal(tabs.props.role, 'tablist')
  assert.equal(tree.find(node => node.type === 'ObjectAnalysisPanel').props.active, false)
  assert.ok(!tree.some(node => node.props?.className?.split(' ').includes('report-analysis-active')))
  assert.ok(!tree.some(node => node.props.id === 'subsection-tab-object_analysis'))
  tree.find(node => node.type === 'button' && node.props.children === 'Object Analysis').props.onClick()
  const analysis = render()
  assert.equal(analysis.find(node => node.type === 'ObjectAnalysisPanel').props.active, true)
  assert.ok(analysis.some(node => node.props?.className?.split(' ').includes('report-analysis-active')))
  assert.ok(analysis.some(node => node.props.hidden === true))
  analysis.find(node => node.type === 'ObjectAnalysisPanel').props.onBack()
  assert.ok(!render().some(node => node.props?.className?.split(' ').includes('report-analysis-active')))
  const filters = () => {
    const bar = render().find((node) => node.type?.name === 'ObjectFilterBar')
    return nodes(bar.type(bar.props)).filter((node) => node.type === 'button' && node.props['aria-pressed'] !== undefined)
  }
  assert.equal(filters()[0].props['aria-pressed'], true)
  filters()[1].props.onClick()
  filters()[2].props.onClick()
  assert.deepEqual(filters().map((node) => node.props['aria-pressed']), [false, true, true])
  filters()[0].props.onClick()
  assert.equal(filters()[0].props['aria-pressed'], true)
  tree.find((node) => node.props.id === 'subsection-tab-services').props.onClick()
  assert.equal(render().find((node) => node.props.id === 'subsection-tab-services').props['aria-selected'], true)
})

test('Overview stays idle and loads rows only when selected', async () => {
  const harness = createHookHarness()
  const requests = []
  const audits = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async (...args) => { audits.push(args); return null },
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve) => requests.push({ section, resolve, signal: options?.signal })),
    },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
  } })
  const data = {
    vendor: 'palo_alto', source_evidence: { source_name: 'report.xml' },
    deferred_sections: { addresses: 1, source_inventory: 1, policies: 1 },
    sections: { addresses: [], source_inventory: [], policies: [] },
  }
  function render(activeSection) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection, exportStatus: '' }))
    harness.flushEffects()
    return tree
  }

  assert.equal(render('Overview').some((node) => node.type === 'LoadingState'), false)
  assert.equal(requests.length, 0)
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.equal(requests.length, 0)
  assert.equal(audits.length, 0)
  assert.equal(render('Objects').some((node) => node.type === 'LoadingState'), true)
  assert.equal(requests.length, 1)

  requests[0].resolve({ rows: [{ name: 'address-1' }] })
  await Promise.resolve()
  await Promise.resolve()
  const objects = render('Objects')
  assert.equal(objects.find((node) => node.type?.name === 'SourceRowsTable').props.rows[0].name, 'address-1')
  assert.equal(requests.length, 1)
})

test('new deferred sections load only on selection and reuse canonical rows', async () => {
  const { canFetchDeferredSection, isDeferredVendor } = await import('../../../src/features/report/types.ts')
  for (const [vendor, keys] of [
    ['fortigate', ['address_groups', 'services']],
    ['palo_alto', ['unresolved_references']],
    ['cisco_ftd', [
      'policies', 'intrusion_policies', 'network_analysis_policies', 'variable_sets',
      'dns_policies', 'file_policies', 'decryption_policies', 'security_intelligence_policies',
      'access_control_policies', 'prefilter_policies', 'prefilter_rules', 'identity_policies',
      'realms', 'url_categories', 'security_zones', 'ra_vpn_policies',
      'ra_vpn_connection_profiles', 'group_policies', 'ike_policies', 'ipsec_proposals',
      'access_control_logging_settings', 'fmc_coverage',
    'vpn_policy_settings', 'network_discovery', 'rule_classifications', 'external_ca_metadata', 'file_lists', 'geolocation_configuration', 'url_reputation', 'unresolved_references', 'generated_objects',
      'inspection_policies', 'security_intelligence', 'url_objects', 'archived_vpn_evidence',
      'archived_ha_evidence', 'archived_interface_evidence', 'system_settings',
    ]],
  ]) {
    const harness = createHookHarness()
    const requests = []
    const hook = loadCjs('../src/features/report/hooks/useReportSections.ts', {
      react: harness.hooks,
      '../../source/types': {},
      '../../source/sourceApi': {
        getEvidenceIdentity: () => 'fixture-source',
        fetchOverviewAssessment: async () => ({ exposure: [] }),
        fetchPreviewSection: (_vendor, _source, section) =>
          new Promise(resolve => requests.push({ section, resolve })),
      },
      '../presentation/sectionGrouping': presentation,
      '../presentation/systemOverview': { isLifecycleCardData: () => false },
      '../reportFormatting': presentation,
      '../types': { canFetchDeferredSection, isDeferredVendor },
    })
    const data = {
      vendor, source_evidence: { source_name: 'fixture' },
      deferred_sections: Object.fromEntries(keys.map(key => [key, 1])),
      sections: vendor === 'cisco_ftd' ? {} : Object.fromEntries(keys.map(key => [key, []])),
    }
    const group = vendor === 'fortigate' ? 'Objects' : 'Diagnostics & Coverage'
    function render(activeSection, key) {
      harness.resetCursor()
      const report = hook.useReportSections(data, activeSection)
      hook.useDeferredSectionLoader({
        data, sourceIdentity: report.sourceIdentity, activeSection,
        activeObjectSection: key, sections: report.sections,
        sectionResults: report.sectionResults, setSectionState: report.setSectionState,
      })
      harness.flushEffects()
      return report
    }
    render('Overview', keys[0])
    assert.equal(requests.length, 0)
    for (const key of keys) {
      render(group, key)
      const request = requests.at(-1)
      assert.equal(request.section, key)
      request.resolve({ rows: key === 'unresolved_references' ? ['missing object'] : [{ name: key }] })
      await Promise.resolve()
      await Promise.resolve()
      const loaded = render(group, key).sectionResults[key]
      assert.equal(loaded.length, 1)
      assert.equal(loaded[0]['Source section'], key)
      if (key === 'unresolved_references') assert.equal(loaded[0].value, 'missing object')
      else assert.equal(loaded[0].name, key)
    }
    render(group, keys[0])
    assert.deepEqual(requests.map(item => item.section), keys)
  }
})

test('rapid navigation reuses pending section loads and invalidates them on evidence changes', async () => {
  const harness = createHookHarness()
  const requests = []
  const hook = loadCjs('../src/features/report/hooks/useReportSections.ts', {
    react: harness.hooks,
    '../../source/types': {},
    '../../source/sourceApi': {
      getEvidenceIdentity: (_source, digest, evidenceId) => [digest, evidenceId].join(':'),
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise(resolve => requests.push({ section, signal: options.signal, evidenceId: options.evidenceId, resolve })),
    },
    '../presentation/sectionGrouping': presentation,
    '../presentation/systemOverview': { isLifecycleCardData: () => false },
    '../reportFormatting': presentation,
    '../types': {
      canFetchDeferredSection: () => true,
      isDeferredVendor: () => true,
    },
  })
  let data = {
    vendor: 'fortigate', source_digest: 'digest', evidence_id: 'complete',
    source_evidence: { source_name: 'fixture.conf' },
    deferred_sections: { addresses: 1, policies: 1 }, sections: { addresses: [], policies: [] },
  }
  function render(key) {
    harness.resetCursor()
    const report = hook.useReportSections(data, 'Objects')
    hook.useDeferredSectionLoader({
      data, sourceIdentity: report.sourceIdentity, activeSection: 'Objects',
      activeObjectSection: key, sections: report.sections,
      sectionResults: report.sectionResults, setSectionState: report.setSectionState,
    })
    harness.flushEffects()
    return report
  }
  render('addresses')
  render('policies')
  render('addresses')
  assert.deepEqual(requests.map(item => item.section), ['addresses', 'policies'])
  assert.ok(requests.every(item => !item.signal.aborted))
  data = { ...data, evidence_id: 'partial' }
  render('addresses')
  assert.ok(requests.slice(0, 2).every(item => item.signal.aborted))
  assert.equal(requests[2].evidenceId, 'partial')
  requests[0].resolve({ rows: [{ name: 'stale' }] })
  requests[1].resolve({ rows: [{ name: 'stale policy' }] })
  requests[2].resolve({ rows: [{ name: 'current' }] })
  await Promise.resolve()
  await Promise.resolve()
  const result = render('addresses')
  assert.equal(result.sectionResults.addresses[0].name, 'current')
  assert.equal(result.sectionResults.addresses[0]['Source section'], 'addresses')
  assert.equal(result.sectionResults.policies, undefined)
})

test('small loaded sections remain cached beyond the old five-section cap', async () => {
  const harness = createHookHarness()
  const requests = []
  const sourceApi = {
    getEvidenceIdentity: () => 'fixture-source',
    fetchPreviewSection: (_vendor, _source, section) =>
      new Promise((resolve) => requests.push({ section, resolve })),
  }
  const reportTypes = {
    canFetchDeferredSection: (_vendor, section) => section !== 'not-fetchable',
    isDeferredVendor: (vendor) => vendor === 'juniper_srx',
  }
  const hook = loadCjs('../src/features/report/hooks/useReportSections.ts', {
    react: harness.hooks,
    '../../source/types': {},
    '../../source/sourceApi': sourceApi,
    '../presentation/sectionGrouping': presentation,
    '../presentation/systemOverview': { isLifecycleCardData: () => false },
    '../reportFormatting': presentation,
    '../types': reportTypes,
  })
  const keys = ['addresses', 'source_inventory', 'address_groups', 'policies', 'effective_objects', 'inheritance']
  const data = {
    vendor: 'juniper_srx',
    source_evidence: { source_name: 'fixture.conf' },
    deferred_sections: Object.fromEntries(keys.map((key) => [key, 5_000])),
    sections: {},
  }
  function render(activeObjectSection) {
    harness.resetCursor()
    const report = hook.useReportSections(data, 'Objects')
    hook.useDeferredSectionLoader({
      data,
      sourceIdentity: report.sourceIdentity,
      activeSection: 'Objects',
      activeObjectSection,
      sections: report.sections,
      sectionResults: report.sectionResults,
      setSectionState: report.setSectionState,
    })
    harness.flushEffects()
    return report
  }

  for (const key of keys) {
    render(key)
    const request = requests.findLast((item) => item.section === key && !item.done)
    assert.ok(request, `expected ${key} to load when selected`)
    request.done = true
    request.resolve({ rows: [{ name: key }] })
    await Promise.resolve()
    await Promise.resolve()
  }

  assert.equal(render('inheritance').sectionResults.addresses[0].name, 'addresses')
  assert.equal(requests.length, keys.length)
  render('addresses')
  assert.equal(requests.length, keys.length)
})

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

test('active deferred tab loads on demand and source changes abort stale requests', async () => {
  const harness = createHookHarness()
  const requests = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async () => null,
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve) => requests.push({ section, resolve, signal: options?.signal })),
    },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
  } })
  const initial = { vendor: 'palo_alto', source_evidence: { source_name: 'first.xml' }, deferred_sections: { addresses: 1, source_inventory: 1, policies: 1, nat: 1 }, sections: { addresses: [], source_inventory: [], policies: [], nat: [] } }
  const replacement = { ...initial, source_evidence: { source_name: 'second.xml' } }
  function render(data) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection: 'Objects', exportStatus: '' }))
    harness.flushEffects()
    return tree
  }
  render(initial)
  assert.deepEqual(requests.map(({ section }) => section), ['addresses'])
  render(replacement)
  assert.equal(requests.slice(0, 1).every(({ signal }) => signal.aborted), true)
  assert.deepEqual(requests.slice(1).map(({ section }) => section), ['addresses'])
  requests[0].resolve({ rows: [{ name: 'stale-address' }] })
  await Promise.resolve()
  const next = render(replacement)
  assert.notEqual(next.find((node) => node.type?.name === 'SourceRowsTable')?.props.rows[0]?.name, 'stale-address')
  assert.equal(requests.length, 2)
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

test('Excel controls explain vendor evidence and retain progress and disabled states', async () => {
  const { ExcelExportControls } = await vite.load('/src/features/report/ExcelExportControls.tsx')
  for (const [vendor, evidence] of [
    ['fortigate', 'FAST omits FortiGate Source Inventory and Extraction Coverage.'],
    ['palo_alto', 'FAST omits PAN-OS Source Inventory, Extraction Coverage, and PAN-OS Source Appendix'],
    ['cisco_asa', 'FAST omits Source Inventory and Extraction Coverage.'],
    ['juniper_srx', 'FAST omits Source Inventory and Extraction Coverage.'],
    ['cisco_ftd', 'FAST and FULL retain source evidence worksheets.'],
    ['checkpoint', 'FAST and FULL retain source evidence worksheets.'],
  ]) {
    const html = renderToStaticMarkup(createElement(ExcelExportControls, { vendor, profile: 'full', exporting: true, onProfileChange() {}, onExport() {} }))
    assert.ok(html.includes(evidence), vendor)
    assert.match(html, /<option value="full" selected="">FULL/)
    assert.match(html, /aria-describedby=/)
    assert.match(html, /<select[^>]*disabled=""/)
    assert.match(html, /<button[^>]*disabled=""[^>]*aria-busy="true"/)
    assert.ok(html.includes('Preparing workbook'))
    assert.ok(html.includes('does not imply complete extraction'))
    assert.match(html, /<details class="excel-profile-help"><summary>About Excel profiles<\/summary>/)
    assert.ok(!html.includes('<details class="excel-profile-help" open'), 'Profile explanation is collapsed by default')
  }
})

test('live collection snapshot is retained as report evidence for immediate Excel export', () => {
  const source = readFileSync(new URL('../../../src/features/source/hooks/useSourceIntake.ts', import.meta.url), 'utf8')
  assert.match(source, /const preview = result\.preview\s+if \(!preview\) return/)
  assert.match(source, /rememberSourceDigest\(evidence, preview\.source_digest\)/)
  assert.match(source, /setPreview\(\{ \.\.\.preview, source_evidence: evidence, vendor: resolvedVendor, acquisition: 'Live collection' \}\)/)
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
    assert.equal(tableEl.props.style['--data-row-height'], '35px')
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
    const shell = readFileSync(new URL('../../../src/components/layout/AppShell.css', import.meta.url), 'utf8')
    assert.match(shell, /data-workspace-active-viewport[^}]*min-block-size: 0/)
    assert.match(shell, /data-workspace-layout="fit"[^}]*overflow: clip/)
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
  assert.equal(buttons.filter((node) => node.props.className === 'topology-secondary-cell').length, 2)
  for (const button of buttons) assert.equal(nodes(button.props.children).some((node) => node.type === 'button'), false)
  buttons.find((node) => node.props.className === 'topology-expand-toggle').props.onClick({ stopPropagation() {} })
  buttons.find((node) => node.props.className === 'topology-secondary-cell').props.onClick({ stopPropagation() {} })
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

test('FortiGate WiFi & Switch hides empty (0) tabs without a Show empty tabs toggle', () => {
  const { hooks, resetCursor, isPending, clearPending } = createHookHarness()
  const exports = loadSourceReport(hooks, { overrides: { './ReportDetails': { ReportDetails: 'ReportDetails' } } })
  const data = { vendor: 'fortigate', sections: { wireless_wtps: [], wireless_vaps: [], wtp_profiles: [], wids_profiles: [], managed_switches: [], switch_port_policies: [], nac_policies: [] } }
  let activeSection = 'WiFi & Switch'
  const render = () => {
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

  let rendered = render()
  let tabs = rendered.filter((node) => node.props.role === 'tab' && String(node.props.id ?? '').startsWith('subsection-tab-'))
  assert.equal(tabs.length, 0)
  const toggleBtn = rendered.find((node) => node.type === 'button' && String(node.props.children ?? '').includes('empty tabs'))
  assert.equal(toggleBtn, undefined)
})

test('FortiGate Interfaces & Network hides empty SD-WAN permanently and shows populated settings', async () => {
  const { hooks, resetCursor, isPending, clearPending } = createHookHarness()
  const exports = loadSourceReport(hooks, { overrides: { './ReportDetails': { ReportDetails: 'ReportDetails' } } })

  const emptyData = { vendor: 'fortigate', sections: { interfaces: [{ name: 'port1', vdom: 'root' }] } }
  let activeSection = 'Interfaces & Network'
  const renderTree = (data) => {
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

  let emptyRendered = renderTree(emptyData)
  assert.equal(emptyRendered.find((node) => node.props.id === 'subsection-tab-sdwan'), undefined)
  assert.equal(emptyRendered.find(node => node.type === 'button' && String(node.props.children ?? '').includes('empty tabs')), undefined)
  assert.ok(emptyRendered.some(node => node.props.id === 'subsection-tab-interfaces'))

  const sdwanRows = [{
    vdom: 'root',
    status: 'enable',
    zones: [{ name: 'virtual-wan-link' }],
    members: [{ seq_num: 1, interface: 'wan1', zone: 'virtual-wan-link', gateway: '192.0.2.1', status: 'enable' }],
    health_checks: [{ name: 'PingCheck', server: '8.8.8.8', protocol: 'ping', members: [1], sla: [{ id: 1, health_check: 'PingCheck', latency_threshold: null, jitter_threshold: 20 }] }],
    services: [{ id: 1, name: 'VideoConferencing', src: ['192.168.4.0/23'], mode: 'priority', link_cost_factor: 'bibandwidth', health_check: ['PingCheck'], sla: [{ health_check: 'PingCheck', id: 1, resolution_status: 'Resolved' }], priority_members: [1], status: 'enable' }],
  }]
  const sdwanData = {
    vendor: 'fortigate',
    sections: {
      interfaces: [{ name: 'wan1', vdom: 'root' }],
      sdwan: sdwanRows,
    },
  }
  let tree = renderTree(sdwanData)
  const sdwanTab = tree.find((node) => node.props.id === 'subsection-tab-sdwan')
  assert.equal(String(sdwanTab.props.children), 'SD-WAN (1)')
  sdwanTab.props.onClick()
  tree = renderTree(sdwanData)
  const sdwanViewNode = tree.find((node) => node.type === 'SdwanView')
  assert.ok(sdwanViewNode, 'Selecting SD-WAN tab should mount SdwanView')
  assert.equal(sdwanViewNode.props.rows.length, 1)
  const noRules = renderTree({ ...sdwanData, sections: { ...sdwanData.sections, sdwan: sdwanRows.map(row => ({ ...row, services: [] })) } })
  assert.equal(String(noRules.find(node => node.props.id === 'subsection-tab-sdwan').props.children), 'SD-WAN')
  // A remembered tab must not resurrect a now-empty subsection; a deferred count must remain navigable.
  const fallback = renderTree({ ...emptyData, sections: { ...emptyData.sections, sdwan: [], zones: [], routes: [] }, deferred_sections: { routes: 3 } })
  assert.equal(fallback.find(node => node.props.id === 'subsection-tab-sdwan'), undefined)
  assert.equal(fallback.find(node => node.props.id === 'subsection-tab-zones'), undefined)
  assert.equal(fallback.find(node => node.props.id === 'subsection-tab-interfaces').props['aria-selected'], true)
  assert.equal(String(fallback.find(node => node.props.id === 'subsection-tab-routes').props.children), 'Routes (3)')
  assert.ok(!fallback.some(node => node.type === 'button' && String(node.props.children ?? '').includes('empty tabs')))
  const { SdwanView } = await vite.load('/src/features/report/SdwanView.tsx')
  const html = renderToStaticMarkup(createElement(SdwanView, { rows: sdwanRows, scope: '' }))
  assert.ok(html.includes('Configured SD-WAN topology'))
  assert.ok(html.includes('SD-WAN subsections'))
  assert.ok(html.includes('virtual-wan-link'))
  assert.ok(html.includes('wan1'))
  assert.ok(html.includes('Performance SLA'))
  assert.ok(html.includes('References'))
  assert.ok(!html.includes('Relationship view'))
  assert.ok(!html.includes('Expand diagram'))
  assert.ok(!html.includes('VideoConferencing'))
  assert.ok(!html.includes('Toggle multi-line wrapping'))
  const emptyHtml = renderToStaticMarkup(createElement(SdwanView, { rows: [], scope: '' }))
  assert.ok(emptyHtml.includes('No SD-WAN configuration found.'))
})

test('cached and uncached workspaces stay idle until a section or audit is requested', async (t) => {
  const harness = createHookHarness()
  const auditRequests = []
  const sectionRequests = []
  const frames = new Map()
  let frameId = 0
  globalThis.requestAnimationFrame = (callback) => { frames.set(++frameId, callback); return frameId }
  globalThis.cancelAnimationFrame = (id) => frames.delete(id)
  t.after(() => {
    delete globalThis.requestAnimationFrame
    delete globalThis.cancelAnimationFrame
  })

  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: (_vendor, source, { signal }) =>
        new Promise((resolve) => auditRequests.push({ source, signal, resolve })),
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve) => sectionRequests.push({ section, signal: options?.signal, resolve })),
    },
    './SecurityAuditPanel': { PublicExposureCard: 'PublicExposureCard', SecurityAuditPanel: 'SecurityAuditPanel' },
  } })

  let uncachedData = {
    vendor: 'palo_alto',
    analysis_cached: false,
    source_evidence: { source_name: 'uncached.xml' },
    deferred_sections: { addresses: 5, source_inventory: 5, policies: 5 },
    sections: { addresses: [], source_inventory: [], policies: [] },
  }
  function render(activeSection) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data: uncachedData, activeSection, exportStatus: '' }))
    harness.flushEffects()
    return tree
  }

  render('Overview')
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(frames.size, 0)
  assert.equal(auditRequests.length, 0)
  assert.equal(sectionRequests.length, 0)
  uncachedData = { ...uncachedData, analysis_cached: true }
  render('Overview')
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.equal(auditRequests.length, 0)
  assert.equal(sectionRequests.length, 0)

  render('Objects')
  assert.deepEqual(sectionRequests.map(({ section }) => section), ['addresses'])

  render('Security Audit')
  assert.equal(auditRequests.length, 1)
})

test('FortiGate enables deferred policies fetch while keeping Overview NAT and policy counts', async () => {
  const { canFetchDeferredSection } = await import('../../../src/features/report/types.ts')
  assert.equal(canFetchDeferredSection('fortigate', 'policies'), true)
  assert.equal(canFetchDeferredSection('palo_alto', 'policies'), true)
  assert.equal(canFetchDeferredSection('cisco_asa', 'policies'), true)
  assert.equal(canFetchDeferredSection('cisco_ftd', 'policies'), true)
  assert.equal(canFetchDeferredSection('cisco_ftd', 'addresses'), true)
  assert.equal(canFetchDeferredSection('cisco_ftd', 'address_groups'), true)
  assert.equal(canFetchDeferredSection('checkpoint', 'policies'), true)
  assert.equal(canFetchDeferredSection('checkpoint', 'addresses'), true)
  assert.equal(canFetchDeferredSection('cisco_asa', 'nat'), false)

  const harness = createHookHarness()
  const requests = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async () => null,
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve) => requests.push({ section, resolve, signal: options?.signal })),
    },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
  } })
  const data = {
    vendor: 'fortigate',
    source_evidence: { source_name: 'fgt.conf' },
    summary: { objects: { addresses: 2, address_groups: 0, services: 1, service_groups: 0, policies: 1, interfaces: 1 }, records: 4 },
    deferred_sections: { addresses: 2, policies: 1, source_inventory: 4 },
    sections: { addresses: [], policies: [], nat: [{ policy_id: 1, vdom: 'root' }], source_inventory: [] },
  }
  function render(activeSection) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection, exportStatus: '' }))
    harness.flushEffects()
    return tree
  }

  const overviewText = render('Overview')
  assert.equal(overviewText.some((node) => node.type === 'LoadingState'), false)
  assert.ok(overviewText.some(node => node.props?.className === 'ui-kv-grid ui-kv-grid-bordered fw-summary-strip'))
  assert.ok(overviewText.some(node => node.type === 'button' && node.props?.className?.includes('fw-summary-tile') && typeof node.props.onClick === 'function'))
  render('Policies & NAT')
  assert.equal(requests.some((item) => item.section === 'policies'), true)
  requests.find((item) => item.section === 'policies').resolve({
    rows: [{ policy_id: 1, name: 'allow-web', vdom: 'root', action: 'accept' }],
  })
  await Promise.resolve()
  const policiesView = render('Policies & NAT')
  assert.equal(policiesView.find((node) => node.type?.name === 'SourceRowsTable').props.rows[0].name, 'allow-web')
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


test('FortiGate subsection navigation uses concise labels while retaining source keys and counts', () => {
  const examples = [
    { section: 'VPN', sections: { vpn_inspector: [{ name: 'vpn1' }], vpn_tunnels: [{ name: 'vpn1' }], vpn_phase2: [{ name: 'p2' }] }, labels: { vpn_inspector: 'VPN Inspector (1)', vpn_tunnels: 'Phase 1 (1)', vpn_phase2: 'Phase 2 (1)' } },
    { section: 'WiFi & Switch', sections: { physical_switches: [{ name: 'sw1' }], switch_8021x_policies: [{ name: 'dot1x' }], switch_lldp_profiles: [{ name: 'lldp' }], switch_qos_policies: [{ name: 'qos' }] }, labels: { physical_switches: 'Switches (1)', switch_8021x_policies: '802.1X Policies (1)', switch_lldp_profiles: 'LLDP Profiles (1)', switch_qos_policies: 'QoS Policies (1)' } },
    { section: 'System & Logs', sections: { system_global: [{ hostname: 'fw1' }], system_dns: [{ primary: '192.0.2.1' }], system_ntp: [{ server: '192.0.2.2' }] }, labels: { system_global: 'Global', system_dns: 'DNS', system_ntp: 'NTP' } },
  ]
  for (const example of examples) {
    const harness = createHookHarness()
    const { SourceReport } = loadSourceReport(harness.hooks)
    const data = { vendor: 'fortigate', sections: example.sections }
    let tree
    let attempts = 0
    do {
      assert.ok(++attempts < 25, 'Report entered a render loop')
      harness.clearPending()
      harness.resetCursor()
      tree = nodes(SourceReport({ data, activeSection: example.section, exportStatus: '' }))
    } while (harness.isPending())
    for (const [key, expected] of Object.entries(example.labels)) {
      const tab = tree.find(node => node.props.id === 'subsection-tab-' + key)
      assert.ok(tab, key)
      assert.equal(String(tab.props.children), expected)
    }
  }
})


test('System & Logs category navigation restores the last selected subsection and hides empty categories', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const data = { vendor: 'fortigate', sections: {
    system_global: [{ hostname: 'fw1' }], system_dns: [{ primary: '192.0.2.1' }],
    system_ntp: [], snmp_sysinfo: [{ name: 'fw1' }], snmp_users: [{ name: 'monitor' }],
    automation_stitches: [{ name: 'stitch1' }], automation_actions: [{ name: 'action1' }],
  } }
  function render() {
    let tree
    let attempts = 0
    do {
      assert.ok(++attempts < 25)
      harness.clearPending()
      harness.resetCursor()
      tree = nodes(SourceReport({ data, activeSection: 'System & Logs', exportStatus: '' }))
    } while (harness.isPending())
    return tree
  }
  const tab = (tree, id) => tree.find(node => node.props.id === id)
  let tree = render()
  assert.ok(tab(tree, 'category-General'))
  assert.equal(tab(tree, 'category-General').props.children, 'General')
  assert.equal(tab(tree, 'subsection-tab-system_global').props['aria-selected'], true)
  assert.equal(tab(tree, 'subsection-tab-system_ntp'), undefined)
  assert.equal(tab(tree, 'category-Logging'), undefined)
  tab(tree, 'subsection-tab-system_dns').props.onClick()
  tree = render()
  tab(tree, 'category-Monitoring').props.onClick()
  tree = render()
  assert.equal(tab(tree, 'subsection-tab-snmp_users').props.children, 'SNMP Users (1)')
  tab(tree, 'subsection-tab-snmp_users').props.onClick()
  tree = render()
  assert.equal(tab(tree, 'subsection-tab-snmp_users').props['aria-selected'], true)
  tab(tree, 'category-General').props.onClick()
  tree = render()
  assert.equal(tab(tree, 'subsection-tab-system_dns').props['aria-selected'], true)
})
