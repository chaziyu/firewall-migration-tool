import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import * as presentation from '../../../src/features/report/reportPresentation.ts'
import {
  fieldLabel,
  isLifecycleCardData,
  reportSections,
} from '../../../src/features/report/reportPresentation.ts'
import {
  createHookHarness,
  createSharedVite,
  loadCjs,
  loadSourceReport,
  nodes,
} from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

import { SAMPLE_PM, SAMPLE_SSL_TO_IPSEC, SAMPLE_AUDIT, SAMPLE_LIFECYCLE, reportProps } from './reportPanelFixtures.mjs'

test('Phase 3 panels render forms and results cleanly for FortiGate and Palo Alto', async () => {
  const { PolicyLookupPanel } = await vite.load('/src/features/report/PolicyLookupPanel.tsx')
  const { RouteLookupPanel } = await vite.load('/src/features/report/RouteLookupPanel.tsx')
  const { PacketTracePanel } = await vite.load('/src/features/report/PacketTracePanel.tsx')
  const { ConfigDiffPanel } = await vite.load('/src/features/report/ConfigDiffPanel.tsx')

  const fgSections = {
    interfaces: [{ name: 'internal', vdom: 'root' }, { name: 'wan1', vdom: 'root' }],
    zones: [{ name: 'Z_LAN' }],
    policies: [{ policy_id: 1, vdom: 'root' }],
  }
  const paSections = {
    interfaces: [{ name: 'ethernet1/1' }],
    zones: [{ name: 'trust' }, { name: 'untrust' }],
    virtual_routers: [{ name: 'default' }],
    security_rules: [{ name: 'Allow', vsys: 'vsys1' }],
  }

  const polHtml = renderToStaticMarkup(createElement(PolicyLookupPanel, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
    sections: fgSections,
  }))
  assert.ok(polHtml.includes('Policy Lookup'))
  assert.ok(polHtml.includes('Evaluate Policy'))
  assert.ok(polHtml.includes('Z_LAN'))

  const routeHtml = renderToStaticMarkup(createElement(RouteLookupPanel, {
    vendor: 'palo_alto',
    sourceEvidence: { vendor: 'palo_alto', source_text: '' },
    sections: paSections,
  }))
  assert.ok(routeHtml.includes('Route Lookup'))
  assert.ok(routeHtml.includes('Lookup Route'))
  assert.ok(routeHtml.includes('default'))
  assert.match(routeHtml, /fw-route-form/)
  assert.match(routeHtml, />Reset<\/button>/)
  const contextualHtml = renderToStaticMarkup(createElement(RouteLookupPanel, {
    vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, sections: fgSections, onClose() {},
  }))
  assert.match(contextualHtml, /Back to network/)
  assert.doesNotMatch(contextualHtml, /fw-route-context/)

  const traceHtml = renderToStaticMarkup(createElement(PacketTracePanel, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
    sections: fgSections,
  }))
  assert.ok(traceHtml.includes('Packet Trace'))
  assert.ok(traceHtml.includes('Trace Packet'))
  assert.ok(traceHtml.includes('Auto (reverse route)'))
  assert.doesNotMatch(traceHtml, /Check return path symmetry|type="checkbox"/)

  const diffHtml = renderToStaticMarkup(createElement(ConfigDiffPanel, {
    vendor: 'palo_alto',
    sourceEvidence: { vendor: 'palo_alto', source_text: '' },
    currentFilename: 'fw-baseline.xml',
  }))
  assert.ok(diffHtml.includes('fw-compare-baseline-row'))
  assert.ok(diffHtml.includes('fw-compare-upload'))
  assert.ok(diffHtml.includes('Drop comparison configuration here'))
  assert.ok(!diffHtml.includes('fw-diff-snapshots'))
  assert.ok(!diffHtml.includes('Firewall-Aware Structural Config Diff'))
  assert.ok(diffHtml.includes('fw-baseline.xml'))
  assert.ok(!diffHtml.includes('Compare Configs'))
  assert.ok(diffHtml.includes('Automatically compares on selection'))
  assert.ok(!diffHtml.includes('Retry comparison'))

  const juniperDiffHtml = renderToStaticMarkup(createElement(ConfigDiffPanel, {
    vendor: 'juniper_srx',
    sourceEvidence: { vendor: 'juniper_srx', source_text: '' },
    currentFilename: 'fw-baseline.set',
  }))
  assert.ok(juniperDiffHtml.includes('fw-compare-baseline-row'))
  assert.ok(!juniperDiffHtml.includes('Typed Junos Configuration Diff'))
  assert.ok(juniperDiffHtml.includes('.set, .txt, .conf'))
  const isStatic = process.env.VITE_BROWSER_RUNTIME === '1'
  for (const [vendor, extensions] of [['fortigate', '.conf,.cfg,.txt'], ['cisco_asa', '.cfg,.txt,.conf'], ['juniper_srx', '.set,.txt,.conf'], ['palo_alto', '.xml']]) {
    const html = renderToStaticMarkup(createElement(ConfigDiffPanel, {
      vendor, sourceEvidence: { vendor, source_text: '' }, currentFilename: 'baseline.conf',
    }))
    assert.equal(html.includes('accept="' + extensions + '"'), !isStatic)
    assert.ok(!html.includes('.json'), 'Do not advertise unsupported comparison snapshots')
  }
  assert.ok(juniperDiffHtml.includes('coverage is limited to supported configuration evidence'))
})

test('SourceReport wires Overview sub-tabs, Policy Lookup tab, and Route Lookup tab for FG/PA', () => {
  const { hooks, resetCursor } = createHookHarness()
  const modExports = loadSourceReport(hooks)

  const fgData = {
    vendor: 'fortigate',
    source_evidence: { vendor: 'fortigate', source_text: 'config system global', source_name: 'edge.conf' },
    sections: {
      policies: [{ policy_id: 1, name: 'Allow' }],
      interfaces: [{ name: 'port1' }],
    },
  }
  let activeSection = 'Overview'
  const render = () => {
    resetCursor()
    return nodes(modExports.SourceReport({
      data: fgData,
      activeSection,
      onSectionChange(next) { activeSection = next },
      exportStatus: '',
    }))
  }

  let tree = render()
  const traceTab = tree.find((n) => n.props?.role === 'tab' && n.props?.children === 'Trace Packet')
  const diffTab = tree.find((n) => n.props?.role === 'tab' && n.props?.children === 'Compare Config')
  assert.ok(traceTab && diffTab)

  traceTab.props.onClick()
  tree = render()
  assert.ok(tree.some((n) => n.type === 'PacketTracePanel'))

  diffTab.props.onClick()
  tree = render()
  assert.ok(tree.some((n) => n.type === 'ConfigDiffPanel'))

  activeSection = 'Policies & NAT'
  tree = render()
  const polTab = tree.find((n) => n.props?.role === 'tab' && n.props?.children === 'Policy Lookup')
  assert.ok(polTab)
  polTab.props.onClick()
  tree = render()
  assert.ok(tree.some((n) => n.type === 'PolicyLookupPanel'))
  assert.ok(!tree.some((n) => n.props?.className === 'report-toolbar fw-table-toolbar'))

  activeSection = 'Interfaces & Network'
  tree = render()
  assert.ok(!tree.some(n => n.props?.role === 'tab' && n.props?.children === 'Route Lookup'))
  const routeAction = tree.find(n => n.type === 'button' && n.props?.children === 'Route Lookup') ?? tree.find(n => typeof n.props?.onOpenRouteLookup === 'function')
  assert.ok(routeAction)
  ;(routeAction.props.onOpenRouteLookup ?? routeAction.props.onClick)()
  tree = render()
  const lookup = tree.find(n => n.type === 'RouteLookupPanel')
  assert.ok(lookup)
  assert.ok(!tree.some(n => n.props?.['aria-label'] === 'Source subsections'))
  assert.ok(!tree.some(n => n.props?.id === 'subsection-tab-interfaces'))
  lookup.props.onClose()
  tree = render()
  assert.ok(!tree.some(n => n.type === 'RouteLookupPanel'))
  assert.ok(tree.some(n => n.props?.id === 'subsection-tab-interfaces' && n.props['aria-selected']))
})

test('SourceReport exposes Juniper Config Diff and configuration-only Route Lookup without packet trace', () => {
  const { hooks, resetCursor } = createHookHarness()
  const { SourceReport } = loadSourceReport(hooks)
  const data = {
    vendor: 'juniper_srx',
    source_evidence: { vendor: 'juniper_srx', source_text: 'set system host-name edge', source_name: 'edge.set' },
    sections: { interfaces: [{ name: 'ge-0/0/0' }] },
  }
  let activeSection = 'Overview'
  const render = () => {
    resetCursor()
    return nodes(SourceReport({
      data,
      activeSection,
      onSectionChange(next) { activeSection = next },
      exportStatus: '',
    }))
  }

  let tree = render()
  assert.ok(tree.some((node) => node.props?.role === 'tab' && node.props?.children === 'Compare Config'))
  assert.ok(!tree.some((node) => node.props?.role === 'tab' && node.props?.children === 'Trace Packet'))
  const diffTab = tree.find((node) => node.props?.role === 'tab' && node.props?.children === 'Compare Config')
  diffTab.props.onClick()
  tree = render()
  assert.ok(tree.some((node) => node.type === 'ConfigDiffPanel'))

  activeSection = 'Interfaces & Network'
  tree = render()
  assert.ok(!tree.some(n => n.props?.role === 'tab' && n.props?.children === 'Route Lookup'))
  const routeAction = tree.find(n => n.type === 'button' && n.props?.children === 'Route Lookup') ?? tree.find(n => typeof n.props?.onOpenRouteLookup === 'function')
  assert.ok(routeAction)
  ;(routeAction.props.onOpenRouteLookup ?? routeAction.props.onClick)()
  tree = render()
  assert.ok(tree.some((node) => node.type === 'RouteLookupPanel'))
})

test('packet trace presents Local-In as a local destination and preserves complete stage evidence', async () => {
  const { PacketTraceResult } = await vite.load('/src/features/report/components/PacketTraceResult.tsx')
  const result = {
    vendor: 'fortigate', valid: true, verdict: 'LOCAL-IN', src: '192.0.2.10', dst: '192.0.2.1:443',
    ingress: 'lan', egress: 'mgmt (Local-In)', policy: 'HTTPS configured; access unverified',
    nat: 'None', return_path: 'Configured reverse route; unverified',
    warnings: ['Learned routes are unavailable in this backup.'],
    steps: [{ step: '1', stage: 'Local-In (To Firewall)', outcome: 'Long outcome that must remain readable in full', details: 'Complete configured access evidence.', tone: 'warn' }],
  }
  const html = renderToStaticMarkup(createElement(PacketTraceResult, {
    result, sections: { interfaces: [{ name: 'mgmt' }, { name: 'lan' }] },
  }))
  assert.match(html, /Local-In — access unverified/)
  assert.match(html, /Local destination interface/)
  assert.doesNotMatch(html, /Egress candidate/)
  assert.match(html, /Long outcome that must remain readable in full/)
  assert.match(html, /Complete configured access evidence/)
  assert.match(html, /Learned routes are unavailable/)
  assert.match(html, /View interface/)
  assert.match(html, /fw-trace-stages/)
  assert.match(html, /<details open=""/)
})

test('packet trace presentation distinguishes deny, unresolved and L2 results without inventing stages', async () => {
  const { packetTracePresentation, packetTraceInspectorTargets } = await vite.load('/src/features/report/presentation/packetTraceResult.ts')
  const base = { vendor: 'fortigate', valid: true }
  assert.equal(packetTracePresentation({ ...base, verdict: 'DENY', egress: 'mgmt (Local-In)' }).title, 'Local-In — denied by modeled configuration')
  assert.equal(packetTracePresentation({ ...base, verdict: 'INDETERMINATE', egress: 'mgmt (Local-In)' }).local, true)
  assert.equal(packetTracePresentation({ ...base, verdict: 'DROP', egress: 'No Route' }).title, 'No configured route found')
  assert.equal(packetTracePresentation({ ...base, verdict: 'L2 DIRECT' }).l2, true)
  assert.equal(packetTracePresentation({ ...base, verdict: 'ALLOW' }).tone, 'allow')
  const trace = { ...base, verdict: 'ALLOW', policy: '#10 — Allow LAN (accept)', ingress: 'lan', egress: 'wan1' }
  const sections = { policies: [{ policy_id: 10, name: 'Allow LAN', vdom: 'root' }, { policy_id: 10, name: 'Allow LAN', vdom: 'corp' }], interfaces: [{ name: 'lan', vdom: 'root' }] }
  assert.equal(packetTraceInspectorTargets(trace, sections).policy, undefined)
  assert.equal(packetTraceInspectorTargets(trace, sections, 'root').policy.row.vdom, 'root')
  assert.equal(packetTraceInspectorTargets(trace, sections, 'corp').ingress, undefined)
  assert.equal(packetTraceInspectorTargets({ ...trace, policy: '#10 — Different (accept)' }, sections, 'root').policy, undefined)
  assert.equal(packetTraceInspectorTargets(trace, {}).policy, undefined)
})

test('packet trace requests return-path evaluation without a checkbox', async () => {
  const harness = createHookHarness()
  const requests = []
  const { PacketTracePanel } = loadCjs('../src/features/report/PacketTracePanel.tsx', {
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/Button': { Button: 'button' },
    '../../components/common/FormGrid': { FormGrid: 'div' },
    './components/PacketTraceResult': { PacketTraceResult: 'PacketTraceResult' },
    '../../components/templates': { ToolRunnerTemplate: 'ToolRunnerTemplate' },
    '../source/sourceApi': { runPacketTrace: async (_vendor, _source, request) => {
      requests.push(request)
      return { vendor: 'fortigate', valid: true, verdict: 'INDETERMINATE' }
    } },
    './simulatorOptions': { extractSimulatorOptions: () => ({ vdoms: ['root'], interfaces: ['wan1'], virtualRouters: [] }), extractTraceIngressOptions: () => [{ name: 'wan1', disabled: false, verified: true }] },
  })
  const props = { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, sections: {} }
  const render = () => { harness.resetCursor(); return PacketTracePanel(props) }
  let tree = nodes(render().props.inputPanel)
  tree.find(node => node.props?.placeholder === 'e.g. 10.10.10.25').props.onChange({ target: { value: '192.0.2.10' } })
  tree.find(node => node.props?.placeholder === 'e.g. 8.8.8.8').props.onChange({ target: { value: '198.51.100.1' } })
  tree = nodes(render().props.inputPanel)
  assert.ok(!tree.some(node => node.props?.type === 'checkbox'))
  await tree.find(node => node.type === 'form').props.onSubmit({ preventDefault() {} })
  assert.equal(requests.length, 1)
  assert.equal(requests[0].check_return, true)
  assert.ok(render().props.resultPanel)
  tree = nodes(render().props.inputPanel)
  tree.find(node => node.props?.placeholder === 'e.g. 8.8.8.8').props.onChange({ target: { value: '203.0.113.1' } })
  assert.equal(render().props.resultPanel, undefined)
})

test('packet trace options reflect backend eligibility and VDOM scope', async () => {
  const { extractTraceIngressOptions } = await vite.load('/src/features/report/simulatorOptions.ts')
  const sections = { interfaces: [
    { name: 'PPPoE_V621', vdom: 'root', trace_ingress: { eligible: false, reason: 'Parent wan1 unavailable: Administratively disabled' } },
    { name: 'PPPoE_V500', vdom: 'root', trace_ingress: { eligible: true } },
    { name: 'duplicate', vdom: 'root', trace_ingress: { eligible: true } },
    { name: 'duplicate', vdom: 'tenant', trace_ingress: { eligible: true } },
    { name: 'zone', type: 'zone' },
    { name: 'legacy', vdom: 'root' },
  ] }
  const all = extractTraceIngressOptions(sections)
  assert.equal(all.find(row => row.name === 'duplicate').disabled, true)
  assert.equal(all.find(row => row.name === 'PPPoE_V621').disabled, true)
  assert.match(all.find(row => row.name === 'PPPoE_V621').reason, /Parent wan1/)
  assert.equal(all.find(row => row.name === 'legacy').verified, false)
  assert.equal(all.some(row => row.name === 'zone'), false)
  const tenant = extractTraceIngressOptions(sections, 'tenant')
  assert.deepEqual(tenant.map(row => row.name), ['duplicate'])
  assert.equal(tenant[0].disabled, false)
  const { PacketTracePanel } = await vite.load('/src/features/report/PacketTracePanel.tsx')
  const html = renderToStaticMarkup(createElement(PacketTracePanel, { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, sections }))
  assert.match(html, /<option[^>]*disabled[^>]*>PPPoE_V621/)
  assert.match(html, /Unavailable interfaces/)
})

test('route result preserves configuration ranking and uncertainty without redundant columns', async () => {
  const { RouteLookupResult } = await vite.load('/src/features/report/RouteLookupPanel.tsx')
  const connected = { vdom: 'root', type: 'Connected', destination: '192.168.200.0/24', prefix_len: 24, gateway: 'Directly Connected', interface: 'mgmt', distance: 0, priority: 0 }
  const fallback = { vdom: 'root', type: 'Static', destination: '0.0.0.0/0', prefix_len: 0, gateway: '192.0.2.1', interface: 'wan1', distance: 10, priority: 0 }
  const result = { valid: true, vendor: 'fortigate', dest_ip: '192.168.200.1', winner: connected, candidates: [connected, fallback], best_candidates: [connected], selection_status: 'unverified', dynamic_routing: true, active_policy_routes: 1 }
  const render = (response, vendor = 'fortigate') => renderToStaticMarkup(createElement(RouteLookupResult, { result: response, vendor }))
  const html = render(result)
  assert.match(html, /Best configured route/)
  assert.match(html, /Best match/)
  assert.match(html, /Lower rank/)
  assert.match(html, /Dynamic routing is configured/)
  assert.match(html, /policy route/)
  assert.match(html, /Configuration only/)
  assert.match(html, />CSV<\/button>/)
  assert.doesNotMatch(html, /title="Prefix"/)
  const equal = { ...connected, interface: 'mgmt2' }
  const tied = render({ ...result, candidates: [connected, equal, fallback], best_candidates: [connected, equal], ambiguous: true })
  assert.match(tied, /2 equal-ranked route candidates/)
  assert.match(tied, /Equal rank/)
  assert.doesNotMatch(tied, /Best match/)
  const cross = render({ ...result, candidates: [connected, { ...fallback, vdom: 'tenant' }] })
  assert.match(cross, /independent routing contexts/)
  assert.doesNotMatch(cross, /Best match|Lower rank/)
  assert.match(render({ ...result, winner: null, candidates: [], best_candidates: [] }), /No configured route match/)
  for (const vendor of ['juniper_srx', 'checkpoint']) {
    const row = { type: 'Configured static route', destination: '192.0.2.0/24', prefix_len: 24, routing_instance: 'default', interface: '-', effective_state: 'INACTIVE' }
    const evidence = render({ valid: true, vendor, dest_ip: '192.0.2.1', winner: null, candidates: [row], selection_status: 'CONFIGURED_CANDIDATES_ONLY' }, vendor)
    assert.match(evidence, /Configured route candidates/)
    assert.match(evidence, /INACTIVE/)
    assert.doesNotMatch(evidence, /Best match|Lower rank/)
  }
})

test('route lookup highlights default prefix, keeps SD-WAN uncertainty and only links unique scoped interfaces', async () => {
  const { RouteLookupResult } = await vite.load('/src/features/report/RouteLookupPanel.tsx')
  const wan = { vdom: 'root', type: 'SD-WAN', destination: '0.0.0.0/0', prefix_len: 0, interface: 'wan2', gateway: '192.0.2.1', distance: 1, priority: 0 }
  const ppp = { ...wan, interface: 'pppoe', gateway: '198.51.100.1' }
  const result = { valid: true, vendor: 'fortigate', dest_ip: '8.8.8.8', winner: wan, candidates: [wan, ppp], best_candidates: [wan, ppp], ambiguous: true }
  const render = interfaces => renderToStaticMarkup(createElement(RouteLookupResult, { result, vendor: 'fortigate', sections: { interfaces } }))
  const html = render([{ name: 'wan2', vdom: 'root' }, { name: 'wan2', vdom: 'tenant' }, { name: 'pppoe', vdom: 'tenant' }])
  assert.match(html, /0\.0\.0\.0\/0 \(Default route\)/)
  assert.match(html, /Equal-ranked SD-WAN candidates do not establish active forwarding/)
  assert.match(html, /aria-label="View interface wan2"/)
  assert.doesNotMatch(html, /aria-label="View interface pppoe"/)
  assert.doesNotMatch(render([{ name: 'wan2', vdom: 'root' }, { name: 'wan2', vdom: 'root' }]), /aria-label="View interface wan2"/)
  assert.doesNotMatch(html, /Equal-ranked candidates<\/dt>/)
})
