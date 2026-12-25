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


test('FMC address counts and filters share canonical classifications even after deferred loading', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const data = { vendor: 'cisco_ftd', sections: { addresses: [
    { name: 'host', type: 'Host', value: '192.0.2.1' },
    { name: 'network', type: 'Network', value: '192.0.2.0/24' },
    { name: 'range', type: 'Range', value: '192.0.2.3-192.0.2.9' },
    { name: 'fqdn', type: 'FQDN', value: 'example.test' },
    { name: 'unknown', type: 'unrecognized' },
  ] } }
  const render = () => {
    harness.resetCursor()
    return nodes(SourceReport({ data, activeSection: 'Objects', exportStatus: '' }))
  }
  const buttons = () => {
    const bar = render().find(node => node.type?.name === 'ObjectFilterBar')
    return nodes(bar.type(bar.props)).filter(node => node.type === 'button' && node.props['aria-pressed'] !== undefined)
  }
  const rows = () => render().find(node => node.type?.name === 'SourceRowsTable').props.rows
  assert.equal(rows().length, 5)
  assert.equal(buttons().length, 6)
  for (const [index, name] of [[1, 'host'], [2, 'network'], [3, 'range'], [4, 'fqdn'], [5, 'unknown']]) {
    buttons()[0].props.onClick()
    buttons()[index].props.onClick()
    assert.deepEqual(rows().map(row => row.name), [name])
  }
  buttons()[0].props.onClick()
  assert.equal(rows().length, 5)
  const selected = render().find(node => node.type?.name === 'SourceRowsTable').props.columns
  assert.ok(selected.includes('address_kind'))
  assert.ok(!selected.includes('type'))
})
