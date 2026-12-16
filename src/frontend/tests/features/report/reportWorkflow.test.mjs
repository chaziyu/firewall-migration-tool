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
  assert.equal(tabs.props.className, 'report-object-tabs fw-tablist')
  assert.equal(tree.find(node => node.type === 'ObjectAnalysisPanel').props.active, false)
  tree.find(node => node.props.id === 'subsection-tab-object_analysis').props.onClick()
  const analysis = render()
  assert.equal(analysis.find(node => node.type === 'ObjectAnalysisPanel').props.active, true)
  assert.ok(!analysis.some(node => node.type?.name === 'ObjectFilterBar'))
  analysis.find(node => node.props.id === 'subsection-tab-addresses').props.onClick()
  const filters = () => {
    const bar = render().find((node) => node.type?.name === 'ObjectFilterBar')
    return nodes(bar.type(bar.props)).filter((node) => node.props.className?.includes('fw-subtab-btn'))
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

test('Overview starts one idle prefetch and reuses it when the section is selected', async () => {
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
  assert.deepEqual(requests.map(({ section }) => section), ['addresses'])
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

test('failed speculative request retries as foreground without exposing a speculative error', async () => {
  const harness = createHookHarness()
  const requests = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async () => null,
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve, reject) => requests.push({ section, prefetch: options?.prefetch, resolve, reject })),
    },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
  } })
  const data = {
    vendor: 'palo_alto', source_evidence: { source_name: 'report.xml' },
    deferred_sections: { addresses: 1, policies: 1 },
    sections: { addresses: [], policies: [] },
  }
  function render(activeSection) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection, exportStatus: '' }))
    harness.flushEffects()
    return tree
  }
  render('Overview')
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.deepEqual(requests.map(({ section, prefetch }) => [section, prefetch]), [['addresses', true]])
  render('Objects')
  assert.equal(requests.length, 1)
  requests[0].reject(new Error('Speculative request skipped'))
  await Promise.resolve()
  await Promise.resolve()
  render('Objects')
  assert.deepEqual(requests.map(({ section, prefetch }) => [section, prefetch]), [['addresses', true], ['addresses', false]])
  requests[1].resolve({ rows: [{ name: 'host' }] })
  await Promise.resolve()
  await Promise.resolve()
  assert.equal(render('Objects').find(node => node.type?.name === 'SourceRowsTable').props.rows[0].name, 'host')
})

test('overview prefetch waits for the preceding request before starting the next one', async () => {
  const harness = createHookHarness()
  const requests = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async () => null,
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise(resolve => requests.push({ section, prefetch: options?.prefetch, resolve })),
    },
  } })
  const data = {
    vendor: 'palo_alto', source_evidence: { source_name: 'report.xml' },
    deferred_sections: { addresses: 1, policies: 1 },
    sections: { addresses: [], policies: [] },
  }
  function render() {
    harness.resetCursor()
    nodes(SourceReport({ data, activeSection: 'Overview', exportStatus: '' }))
    harness.flushEffects()
  }
  render()
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.deepEqual(requests.map(item => item.section), ['addresses'])
  render()
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.equal(requests.length, 1)
  requests[0].resolve({ rows: [{ name: 'host' }] })
  await Promise.resolve()
  await Promise.resolve()
  render()
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.deepEqual(requests.map(item => item.section), ['addresses', 'policies'])
  assert.ok(requests.every(item => item.prefetch === true))
  requests[1].resolve({ rows: [{ name: 'rule' }] })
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
    const report = hook.useReportSections(data, 'Objects', 'summary')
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
    const report = hook.useReportSections(data, 'Objects', 'summary')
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

test('idle prefetch excludes large and non-eligible sections and runs sequentially', async () => {
  const harness = createHookHarness()
  const requests = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async () => null,
      fetchPreviewSection: (_vendor, _source, section) =>
        new Promise(resolve => requests.push({ section, resolve })),
    },
  } })
  const data = {
    vendor: 'palo_alto',
    source_evidence: { source_name: 'sized-report.xml' },
    deferred_sections: { addresses: 30_000, policies: 1, source_inventory: 1, certificates: 1 },
    sections: { addresses: [], policies: [], source_inventory: [], certificates: [] },
  }
  harness.resetCursor()
  nodes(SourceReport({ data, activeSection: 'Overview', exportStatus: '' }))
  harness.flushEffects()
  assert.equal(requests.length, 0)
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.deepEqual(requests.map(item => item.section), ['policies'])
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

test('Overview loads static exposure after its first frame and shares the audit across tabs', async (t) => {
  const harness = createHookHarness()
  const requests = []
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
        new Promise((resolve) => requests.push({ source, signal, resolve })),
    },
    './SecurityAuditPanel': { PublicExposureCard: 'PublicExposureCard', SecurityAuditPanel: 'SecurityAuditPanel' },
  } })
  const data = { vendor: 'palo_alto', source_evidence: { source_name: 'first.xml' }, sections: {} }
  const replacement = { ...data, source_evidence: { source_name: 'second.xml' } }
  const audit = {
    exposure: [{ interface: 'wan', severity: 'critical' }],
    certificate_summary: { expired: 0, expiring_soon: 0 },
    quick_audit: { high_count: 0, med_count: 0 },
    posture: {},
  }
  function render(activeSection, report = data) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data: report, activeSection, exportStatus: '' }))
    harness.flushEffects()
    return tree
  }

  assert.equal(render('Overview').find((node) => node.type === 'PublicExposureCard').props.audit, null)
  assert.equal(requests.length, 0)
  assert.equal(frames.size, 1)
  frames.get(frameId)()
  assert.equal(requests.length, 0)
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(requests.length, 1)

  assert.equal(render('Security Audit').find((node) => node.type === 'SecurityAuditPanel').props.externalLoading, true)
  assert.equal(requests.length, 1)
  assert.equal(requests[0].signal.aborted, false)
  requests[0].resolve(audit)
  await Promise.resolve()
  assert.equal(render('Overview').find((node) => node.type === 'PublicExposureCard').props.audit, audit)
  assert.equal(render('Security Audit').find((node) => node.type === 'SecurityAuditPanel').props.initialAudit, audit)
  assert.equal(requests.length, 1)

  render('Overview', replacement)
  assert.equal(frames.size, 1)
  const panel = render('Security Audit', replacement).find((node) => node.type === 'SecurityAuditPanel')
  assert.equal(frames.size, 0)
  assert.equal(panel.props.initialAudit, null)
  assert.equal(requests.length, 2)
  assert.equal(requests[1].source, replacement.source_evidence)

  render('Overview')
  assert.equal(requests[1].signal.aborted, true)
  requests[1].resolve({ ...audit })
  await Promise.resolve()
  assert.equal(render('Overview').find((node) => node.type === 'PublicExposureCard').props.audit, audit)
  render('Objects')
  assert.equal(frames.size, 0)
})

test('active deferred tabs get a priority slot and source changes abort stale requests', async () => {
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
  assert.deepEqual(requests.map(({ section }) => section), ['addresses', 'source_inventory', 'policies'])
  render(replacement)
  assert.equal(requests.slice(0, 3).every(({ signal }) => signal.aborted), true)
  assert.deepEqual(requests.slice(3).map(({ section }) => section), ['addresses', 'source_inventory', 'policies'])
  requests[0].resolve({ rows: [{ name: 'stale-address' }] })
  await Promise.resolve()
  const next = render(replacement)
  assert.notEqual(next.find((node) => node.type?.name === 'SourceRowsTable')?.props.rows[0]?.name, 'stale-address')
  assert.equal(requests.length, 6)
})

test('CSV export neutralizes formula prefixes and report helpers keep sensitive values out of search', async () => {
  const { csvEscape } = await import('../../../src/features/report/reportCsv.ts')
  assert.equal(csvEscape('=CMD()'), "'=CMD()")
  assert.equal(csvEscape('+1+1'), "'+1+1")
  assert.equal(csvEscape('@SUM(A1)'), "'@SUM(A1)")
  assert.equal(presentation.cellBadgeVariant('action', 'trust'), 'allow')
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

test('PAN-OS topology uses shared connector and expand-all controls', () => {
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
  const collapseAll = tree.find((node) => node.props.children === 'Collapse All')
  assert.ok(collapseAll)
  collapseAll.props.onClick()
  tree = render()
  assert.deepEqual(table().props.rows.map((row) => row.topology_id), ['ae1'])
  const expandAll = tree.find((node) => node.props.children === 'Expand All')
  assert.ok(expandAll)
  expandAll.props.onClick()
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
    const hooks = { useRef: (initial) => ({ current: initial ?? table }), useState: (initial) => [initial, () => {}], useMemo: (factory) => factory(), useEffect: (callback) => callback() }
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
    assert.equal(tableEl.props.style.width, '100%', 'Table stretches to fill container width when sidebar hides')
    assert.ok(String(tableEl.props.style.minWidth || '').endsWith('px'), 'Table keeps minWidth for horizontal scroll')
    const cols = rendered.filter((node) => node.type === 'col')
    assert.ok(cols.every((c) => String(c.props.style?.width || '').endsWith('%')), 'Columns scale proportionally')
    const identityCell = rendered.find((node) => String(node.props?.className ?? '').includes('report-identity') && node.type === 'td')
    const identityBtn = nodes(identityCell).find((node) => node.type === 'button')
    identityBtn.props.onClick()
    assert.equal(selected.name, 'port1', 'Clicking the primary identity cell selects the row')

    const css = readFileSync(new URL('../../../src/features/report/SourceReport.css', import.meta.url), 'utf8')
    const tableRule = css.match(/\.source-report \.report-table-wrap\s*\{([^}]*)\}/)?.[1] ?? ''
    assert.match(tableRule, /height:\s*auto/)
    assert.match(tableRule, /max-height:\s*clamp\(320px,\s*75svh,\s*820px\)/)
    assert.match(tableRule, /overflow:\s*auto/)
    assert.match(css, /\.source-report \.report-table th\s*\{[^}]*position:\s*sticky/)
    assert.equal(Math.max(320, Math.min(900 * 0.75, 820)), 675, 'Desktop table height follows 75svh')
    assert.equal(Math.max(320, Math.min(390 * 0.75, 820)), 320, 'Mobile table height respects its minimum')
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
    useState: (initial) => [initial, () => {}],
    useMemo: (factory) => factory(),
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
  const toggleBtn = rendered.find((node) => node.type === 'button' && String(node.props.className ?? '').includes('fw-empty-tabs-toggle'))
  assert.equal(toggleBtn, undefined)
})

test('FortiGate Interfaces & Network hides SD-WAN (0) behind toggle and shows SD-WAN when populated', async () => {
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
  const emptyToggle = emptyRendered.find((node) => node.type === 'button' && String(node.props.className ?? '').includes('fw-empty-tabs-toggle'))
  assert.equal(String(emptyToggle.props.children), '+ Show empty tabs (1)')
  emptyToggle.props.onClick()
  emptyRendered = renderTree(emptyData)
  const sdwanTabEmpty = emptyRendered.find((node) => node.props.id === 'subsection-tab-sdwan')
  assert.ok(sdwanTabEmpty, 'SD-WAN (0) appears after toggling empty tabs')
  assert.equal(String(sdwanTabEmpty.props.children), 'SD-WAN (0)')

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
  const sdwanScopeBar = tree.find((node) => String(node.props.className ?? '').includes('sdwan-scope-bar'))
  assert.ok(sdwanScopeBar, 'SD-WAN scope bar renders when scopes exist')
  assert.ok(String(sdwanScopeBar.props.className).includes('report-toolbar'), 'SD-WAN scope bar reuses report-toolbar styling')

  const { SdwanView } = await vite.load('/src/features/report/SdwanView.tsx')
  const html = renderToStaticMarkup(createElement(SdwanView, { rows: sdwanRows, scope: '' }))
  assert.ok(html.includes('SD-WAN Status'))
  assert.ok(html.includes('SD-WAN Zones / Members'))
  assert.ok(html.includes('SD-WAN Rules'))
  assert.ok(html.includes('Performance SLA'))
  assert.ok(html.includes('VideoConferencing'))
  assert.ok(html.includes('PingCheck'))
  assert.ok(html.includes('Resolved'))
  assert.ok(html.includes('SLA Target IDs'))
  assert.ok(html.includes('report-toolbar'))
  assert.ok(html.includes('report-table fw-table'))
  assert.ok(html.includes('Clear filters'))
  assert.ok(html.includes('Wrap'))
  assert.ok(html.includes('Columns ('))
  const emptyHtml = renderToStaticMarkup(createElement(SdwanView, { rows: [], scope: '' }))
  assert.ok(emptyHtml.includes('No SD-WAN configuration found.'))
})

test('uncached analyses skip speculative audit and background deferred prefetch until requested', async (t) => {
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

  const uncachedData = {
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
  assert.equal(canFetchDeferredSection('cisco_ftd', 'addresses'), false)
  assert.equal(canFetchDeferredSection('checkpoint', 'policies'), true)
  assert.equal(canFetchDeferredSection('checkpoint', 'addresses'), false)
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
  render('Policies & NAT')
  assert.equal(requests.some((item) => item.section === 'policies'), true)
  requests.find((item) => item.section === 'policies').resolve({
    rows: [{ policy_id: 1, name: 'allow-web', vdom: 'root', action: 'accept' }],
  })
  await Promise.resolve()
  const policiesView = render('Policies & NAT')
  assert.equal(policiesView.find((node) => node.type?.name === 'SourceRowsTable').props.rows[0].name, 'allow-web')
})
